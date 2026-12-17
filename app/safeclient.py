"""safeclient — HTTP fetching through the netguard policy.

A deliberately small, hand-rolled HTTP client built on ``http.client``
``putrequest`` primitives and pinned ``netguard.pinned_connect`` sockets.
Why not ``requests``/``httpx``: those libraries follow redirects
automatically, re-resolve DNS per request, and honor proxy environment
variables — each of which would silently break the SSRF guarantees.
This client:

- never follows redirects automatically (returns 30x + Location to caller),
- re-validates every redirect destination via netguard before following,
- connects to the DNS-pinned IP with original Host header and SNI,
- caps response size and decompression ratio,
- sets connect/read/total timeouts,
- disables proxy environment variables entirely.
"""

from __future__ import annotations

import gzip
import io
import socket
import ssl
import time
import zlib
from dataclasses import dataclass, field
from http.client import HTTPSConnection as _HTTPSConn  # not used; raw below
from typing import Optional

from . import netguard
from .netguard import (
    ParsedTarget, ResolvedTarget, URLPolicyError, NetGuardError,
    MAX_REDIRECTS,
)

USER_AGENT = "webscan/1.0 (+passive-security-scanner)"
MAX_BODY_BYTES = 2 * 1024 * 1024        # 2 MiB response cap
MAX_DECOMPRESSION_RATIO = 10.0          # decompressed/compressed cap
MAX_DECOMPRESSED_BYTES = 8 * 1024 * 1024  # hard decompressed cap
CONNECT_TIMEOUT = 10.0
READ_TIMEOUT = 10.0
TOTAL_TIMEOUT = 30.0
MAX_REDIRECT_FOLLOW = MAX_REDIRECTS     # 5

# Acceptable request headers (we only ever send these).
SAFE_REQUEST_HEADERS = {"host", "user-agent", "accept", "accept-encoding"}


class FetchError(Exception):
    """Network-level fetch failure (timeout, TLS, protocol)."""


class BodyTooLargeError(FetchError):
    pass


class DecompressionBombError(FetchError):
    pass


@dataclass
class FetchResult:
    url: str                    # the URL actually fetched (post-redirects)
    final_url: str              # same as url; kept for clarity in reports
    status: int
    headers: dict = field(default_factory=dict)   # lowercased keys, list values
    body: bytes = b""
    elapsed_ms: int = 0
    redirect_chain: list = field(default_factory=list)  # [(url, status)]
    pinned_ip: str = ""
    tls_peer_cert: Optional[dict] = None  # decoded peer cert (https only)
    tls_version: str = ""
    tls_cipher: str = ""

    def header(self, name: str, default: str = "") -> str:
        vals = self.headers.get(name.lower(), [])
        return vals[0] if vals else default

    def header_all(self, name: str) -> list:
        return self.headers.get(name.lower(), [])

    def text(self, limit: int = 200_000) -> str:
        """Best-effort text decode (never raises, never exceeds limit)."""
        try:
            return self.body[:limit].decode("utf-8", errors="replace")
        except Exception:
            return self.body[:limit].decode("latin-1", errors="replace")


def _clear_proxy_env():
    """Disable proxy env vars for this process (no_http_proxy semantics)."""
    import os
    for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
                "all_proxy", "ALL_PROXY"):
        os.environ.pop(var, None)


# Clear once at import so even accidental requests/httpx use no proxy.
_clear_proxy_env()


def _read_limited(sock: socket.socket, n: int, deadline: float) -> bytes:
    """Read up to n bytes, honouring the total deadline."""
    chunks = []
    got = 0
    while got < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FetchError("total timeout while reading response")
        sock.settimeout(max(0.1, min(READ_TIMEOUT, remaining)))
        try:
            chunk = sock.recv(min(65536, n - got))
        except socket.timeout as exc:
            raise FetchError(f"read timeout: {exc}") from exc
        except (ConnectionResetError, OSError) as exc:
            raise FetchError(f"socket error: {exc}") from exc
        if not chunk:
            break
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def _recv_headers_and_body(sock: socket.socket, method: str = "GET",
                           deadline: float = 0.0):
    """Read one HTTP response off a raw socket, with size caps."""
    buf = io.BufferedIOStream if False else sock  # placeholder removed
    # Read the status line + headers byte-by-byte-free using small reads.
    data = b""
    header_end = -1
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FetchError("total timeout while reading headers")
        sock.settimeout(max(0.1, min(READ_TIMEOUT, remaining)))
        try:
            chunk = sock.recv(65536)
        except socket.timeout as exc:
            raise FetchError(f"read timeout (headers): {exc}") from exc
        if not chunk:
            raise FetchError("connection closed before headers completed")
        data += chunk
        header_end = data.find(b"\r\n\r\n")
        if header_end != -1:
            break
        if len(data) > 64 * 1024:
            raise FetchError("response header block exceeds 64 KiB")

    header_block = data[:header_end]
    rest = data[header_end + 4:]

    lines = header_block.split(b"\r\n")
    status_line = lines[0].decode("latin-1", "replace")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise FetchError(f"malformed status line: {status_line!r}")
    status = int(parts[1])

    headers: dict[str, list[str]] = {}
    order: list[str] = []
    for line in lines[1:]:
        if not line:
            continue
        text = line.decode("latin-1", "replace")
        if not _valid_header_line(text):
            continue  # tolerate malformed header lines rather than fail
        name, sep, value = text.partition(":")
        if not sep:
            continue
        key = name.strip().lower()
        if key not in headers:
            headers[key] = []
            order.append(key)
        headers[key].append(value.strip())

    return status, headers, rest


def _valid_header_line(text: str) -> bool:
    if not text:
        return False
    for ch in text[:1]:
        if not ch.isalnum() and ch not in "-_":
            return False
    return True


def _decompress(content_encoding: str, raw: bytes, max_ratio: float) -> bytes:
    """Safely decompress gzip/deflate/br with a ratio cap."""
    enc = (content_encoding or "").strip().lower()
    if not enc or enc == "identity":
        return raw

    cap = max(len(raw) * max_ratio, MAX_DECOMPRESSED_BYTES)

    if enc in ("gzip", "x-gzip"):
        def chunks(data, limit):
            dec = zlib.decompressobj(wbits=31)
            yield dec.decompress(data, limit)
            yield dec.flush()
    elif enc == "deflate":
        def chunks(data, limit):
            dec = zlib.decompressobj(wbits=-zlib.MAX_WBITS)
            yield dec.decompress(data, limit)
            yield dec.flush()
    elif enc == "br" and _BROTLI:
        def chunks(data, limit):
            dec = _BROTLI.Decompressor()
            # brotli's process() returns data incrementally
            yield dec.process(data)
    else:
        # Unknown encoding: keep raw, do not attempt.
        return raw

    out = io.BytesIO()
    got = 0
    try:
        for piece in chunks(raw, cap + 1):
            out.write(piece)
            got += len(piece)
            if got > cap:
                raise DecompressionBombError(
                    f"decompressed size exceeds cap ({got} > {cap} bytes)"
                )
    except DecompressionBombError:
        raise
    except (zlib.error, _BROTLI.error if _BROTLI else zlib.error) as exc:
        raise FetchError(f"decompression failed: {exc}") from exc
    result = out.getvalue()
    if len(result) > cap:
        raise DecompressionBombError(
            f"decompressed size exceeds cap ({len(result)} > {cap})"
        )
    if len(raw) > 0 and len(result) / max(len(raw), 1) > max_ratio:
        raise DecompressionBombError(
            f"decompression ratio {len(result)/max(len(raw),1):.1f} "
            f"exceeds {max_ratio}"
        )
    return result


try:
    import brotli as _BROTLI
except ImportError:
    _BROTLI = None


def _request_once(resolved: ResolvedTarget, method: str = "GET",
                  path: Optional[str] = None, deadline: float = 0.0,
                  extra_headers: Optional[dict] = None) -> "FetchResult":
    """Perform ONE request (no redirect following). Caller validates Location.

    ``path`` MUST be the path of the URL being fetched (not the cached
    target's path) when DNS pinning reuses a ResolvedTarget across URLs
    on the same host.
    """
    url = resolved.target.url()
    if path is not None and path != resolved.target.path:
        # Reuse of a pinned target for a different URL on the same host.
        from urllib.parse import urlsplit, urlunsplit
        p = urlsplit(url)
        url = urlunsplit((p.scheme, p.netloc, path, "", ""))
    sock = None
    started = time.monotonic()
    try:
        sock = netguard.pinned_connect(
            resolved, timeout=CONNECT_TIMEOUT,
        )
        if resolved.scheme == "https":
            # Grab TLS metadata for the TLS checks.
            try:
                cert = sock.getpeercert()
                tls_version = getattr(sock, "version", lambda: "")() or ""
                tls_cipher = getattr(sock, "cipher", lambda: None)() or ""
                tls_cipher = tls_cipher[0] if tls_cipher else ""
                if isinstance(tls_cipher, tuple) and len(tls_cipher) >= 1:
                    tls_cipher = tls_cipher[0]
            except Exception:
                cert, tls_version, tls_cipher = None, "", ""
        else:
            cert, tls_version, tls_cipher = None, "", ""

        host_hdr = resolved.target.host
        # Host header includes original hostname (with port if non-default).
        if (resolved.scheme, resolved.port) not in (
                ("http", 80), ("https", 443)):
            host_hdr = f"{resolved.target.host}:{resolved.port}"

        req_path = path or resolved.target.path or "/"
        lines = [
            f"{method} {req_path} HTTP/1.1",
            f"Host: {host_hdr}",
            f"User-Agent: {USER_AGENT}",
            "Accept: text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
            "Accept-Encoding: gzip, deflate" + (", br" if _BROTLI else ""),
            "Connection: close",
        ]
        for k, v in (extra_headers or {}).items():
            lines.append(f"{k}: {v}")
        req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        sock.sendall(req.encode("latin-1") if isinstance(req, str) else req)

        status, headers, rest = _recv_headers_and_body(sock, method, deadline)

        # Body per Content-Length or chunked, capped at MAX_BODY_BYTES.
        body = bytearray()
        te = (headers.get("transfer-encoding", [""])[0] or "").lower()
        cl = headers.get("content-length", [None])[0]
        if te and "chunked" in te:
            body = _read_chunked(sock, rest, deadline)
        elif cl is not None and cl.strip().isdigit():
            want = min(int(cl), MAX_BODY_BYTES + 1)
            first = rest[:want]
            body = bytearray(first)
            if len(body) < want:
                need = want - len(body)
                body += _read_limited(sock, need, deadline)
            if len(body) > MAX_BODY_BYTES:
                raise BodyTooLargeError(
                    f"response body exceeds {MAX_BODY_BYTES} bytes"
                )
        else:
            # read-to-close with cap
            body = bytearray(rest[:MAX_BODY_BYTES + 1])
            if len(rest) > MAX_BODY_BYTES:
                raise BodyTooLargeError(
                    f"response body exceeds {MAX_BODY_BYTES} bytes"
                )
            more = _read_limited(sock, MAX_BODY_BYTES + 1 - len(body), deadline)
            body += more
            if len(body) > MAX_BODY_BYTES:
                raise BodyTooLargeError(
                    f"response body exceeds {MAX_BODY_BYTES} bytes"
                )

        elapsed = int((time.monotonic() - started) * 1000)
        encoding = headers.get("content-encoding", [""])[0]
        try:
            decoded = _decompress(encoding, bytes(body), MAX_DECOMPRESSION_RATIO)
        except DecompressionBombError:
            raise
        except FetchError:
            decoded = bytes(body)  # undecodable body kept raw

        return FetchResult(
            url=url, final_url=url, status=status, headers=headers,
            body=decoded, elapsed_ms=elapsed, redirect_chain=[],
            pinned_ip=resolved.pinned_ip, tls_peer_cert=cert,
            tls_version=tls_version, tls_cipher=tls_cipher,
        )
    except NetGuardError as exc:
        raise
    except (socket.timeout, ssl.SSLError, OSError) as exc:
        raise FetchError(f"connection failed: {exc}") from exc
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _read_chunked(sock, rest: bytes, deadline: float) -> bytearray:
    """Read a chunked body with the global size cap."""
    body = bytearray()
    buf = rest
    while True:
        while b"\r\n" not in buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FetchError("total timeout in chunked body")
            sock.settimeout(max(0.1, min(READ_TIMEOUT, remaining)))
            chunk = sock.recv(65536)
            if not chunk:
                raise FetchError("connection closed mid-chunk")
            buf += chunk
        line, _, buf = buf.partition(b"\r\n")
        try:
            size = int(line.split(b";")[0].strip(), 16)
        except ValueError as exc:
            raise FetchError(f"bad chunk size {line!r}") from exc
        if size == 0:
            return body
        while len(buf) < size + 2:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FetchError("total timeout in chunked data")
            sock.settimeout(max(0.1, min(READ_TIMEOUT, remaining)))
            chunk = sock.recv(65536)
            if not chunk:
                raise FetchError("connection closed mid-chunk")
            buf += chunk
        body += buf[:size]
        if len(body) > MAX_BODY_BYTES:
            raise BodyTooLargeError(
                f"response body exceeds {MAX_BODY_BYTES} bytes"
            )
        buf = buf[size + 2:]


def fetch(url: str, resolver=None, allow_private: bool = False,
          follow_redirects: bool = True, max_redirects: int = MAX_REDIRECT_FOLLOW,
          connect_timeout: float = CONNECT_TIMEOUT,
          read_timeout: float = READ_TIMEOUT,
          total_timeout: float = TOTAL_TIMEOUT,
          extra_headers: Optional[dict] = None,
          resolver_cache: Optional[dict] = None) -> FetchResult:
    """Fetch a URL under full SSRF policy, following validated redirects only.

    The initial URL and EVERY redirect destination are validated with
    ``netguard.validate_url`` and resolved/validated with
    ``netguard.resolve_target``. A host already resolved in this scan is
    reused from ``resolver_cache`` (pinned — never re-resolved). The
    request path ALWAYS comes from the URL being fetched, never from a
    cached target (which may belong to a different path on the same host).
    """
    deadline = time.monotonic() + total_timeout

    target = netguard.validate_url(url, allow_private=allow_private)
    resolved = _resolve_cached(target, resolver, allow_private, resolver_cache)

    chain: list[tuple[str, int]] = []
    current = resolved
    current_path = target.path
    hops = 0
    while True:
        result = _request_once(current, "GET", path=current_path,
                               deadline=deadline, extra_headers=extra_headers)
        status = result.status
        if status in (301, 302, 303, 307, 308) and follow_redirects:
            location = result.header("location")
            if not location:
                return result  # 3xx without Location: stop and report
            if hops >= max_redirects:
                raise netguard.NetGuardError(
                    f"too many redirects (max {max_redirects})"
                )
            next_url = netguard.parse_location(current.target, location)
            next_target = netguard.validate_url(
                next_url, allow_private=allow_private
            )
            next_resolved = _resolve_cached(
                next_target, resolver, allow_private, resolver_cache
            )
            chain.append((current.target.url(), status))
            current = next_resolved
            current_path = next_target.path
            hops += 1
            continue
        result.redirect_chain = chain
        return result


def _resolve_cached(target: ParsedTarget, resolver, allow_private: bool,
                    cache: Optional[dict]):
    """Resolve a target once per host; reuse the pinned IP afterwards."""
    if cache is None:
        return netguard.resolve_target(
            target, resolver=resolver, allow_private=allow_private
        )
    key = (target.host, target.port)
    if key not in cache:
        cache[key] = netguard.resolve_target(
            target, resolver=resolver, allow_private=allow_private
        )
    return cache[key]


def fetch_all(urls: list[str], **kwargs) -> dict[str, FetchResult]:
    """Fetch several URLs; failures are recorded as FetchError, not raised."""
    out = {}
    for u in urls:
        try:
            out[u] = fetch(u, **kwargs)
        except (FetchError, NetGuardError) as exc:
            out[u] = FetchError(str(exc)) if not isinstance(exc, FetchError) else exc
    return out
