"""netguard — SSRF and network policy enforcement for webscan.

Every outbound request goes through this module. The guarantees:

1. Scheme is http/https only, explicit port 80 or 443 only.
2. No userinfo in URLs.
3. IDN hosts are normalized via the ``idna`` package.
4. Alternative IPv4 encodings (decimal / octal / hex / truncated forms)
   are decoded BEFORE DNS resolution and validated as IPs.
5. DNS is resolved ONCE per host; every A/AAAA record must be a public,
   authorized address; the connection is then made to a validated IP with
   the original Host header and TLS SNI preserved.
6. Never re-resolve after validation: later fetches in the same scan of the
   same host reuse the pinned IP.
7. Redirects are never followed automatically; each destination is fully
   re-validated (same rules as the initial URL) before being followed.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import re
from dataclasses import dataclass, field
from typing import Iterable, Optional
from urllib.parse import urlsplit, urlunsplit

import idna

from . import __version__  # noqa: F401  (kept importable for debugging)


MAX_REDIRECTS = 5
ALLOWED_SCHEMES = ("http", "https")
ALLOWED_PORTS = {80, 443}
DEFAULT_PORT = {"http": 80, "https": 443}


class NetGuardError(Exception):
    """Base class for all network-policy violations."""


class URLPolicyError(NetGuardError):
    """The URL itself violates policy (scheme/port/userinfo/IDN/private IP)."""


class DNSPolicyError(NetGuardError):
    """DNS resolution returned forbidden or otherwise invalid addresses."""


class DNSResolutionError(NetGuardError):
    """The host did not resolve at all."""


# ---------------------------------------------------------------------------
# Alternative IPv4 literal decoding (decimal / octal / hex / short forms)
# ---------------------------------------------------------------------------

_HEX_OCTET = re.compile(r"^(0[xX][0-9a-fA-F]+|\d+|0[0-7]*)$")
_DEC = re.compile(r"^\d+$")
_OCT = re.compile(r"^0[0-7]*$")
_HEX = re.compile(r"^0[xX][0-9a-fA-F]+$")


def _decode_component(token: str) -> int:
    """Decode one IPv4 component in any of the accepted notations."""
    if _OCT.match(token):  # leading zero => octal, checked BEFORE decimal
        value = int(token, 8)
    elif _DEC.match(token):
        value = int(token, 10)
    elif _HEX.match(token):
        value = int(token, 16)
    else:
        raise URLPolicyError(f"malformed IPv4 component {token!r}")
    if value < 0 or value > 255:
        raise URLPolicyError(f"IPv4 component out of range {token!r}")
    return value


def decode_alt_ipv4(host: str) -> Optional[str]:
    """Decode alternative IPv4 encodings to dotted decimal.

    Handles the classic SSRF bypass forms: pure integer (``2130706433``),
    hexadecimal (``0x7f000001``), octal (``0177.0.0.1``), mixed radix
    (``0x7f.1``), and truncated/implicit-zero forms (``127.1``,
    ``1.1.1``).
    """
    if not host:
        return None

    # Bare integer / bare hex with no dots: single 32-bit value.
    if _DEC.match(host):
        value = int(host)
        if 0 <= value <= 0xFFFFFFFF:
            return str(ipaddress.IPv4Address(value))
        raise URLPolicyError(f"integer IPv4 out of range {host!r}")
    if _HEX.match(host):
        value = int(host, 16)
        if 0 <= value <= 0xFFFFFFFF:
            return str(ipaddress.IPv4Address(value))
        raise URLPolicyError(f"hex IPv4 out of range {host!r}")

    # Dotted forms: 1-4 components, each decimal/octal/hex.
    parts = host.split(".")
    if not 2 <= len(parts) <= 4:
        return None  # not an IPv4 attempt; a DNS name to resolve
    try:
        values = [_decode_component(p) for p in parts]
    except URLPolicyError:
        # components exist but at least one is not numeric-ish; treat as a
        # DNS hostname (e.g. "0x7f.example.com") and let resolution decide
        return None

    # Truncated forms: last component covers the remaining bytes.
    if len(values) == 4:
        octets = values
    else:
        # classic BSD semantics: a.b.c => a.b.(c >> 8).(c & 0xff) etc.
        if len(values) == 1:
            rest = values[0]
        else:
            rest = values[-1]
        if rest >= 256 ** (5 - len(values)):
            raise URLPolicyError(f"IPv4 short form out of range {host!r}")
        prefix = values[:-1]
        remaining = 5 - len(values)  # bytes to expand into
        tail = []
        for shift in range(remaining - 1, -1, -1):
            tail.append((rest >> (8 * shift)) & 0xFF)
        octets = prefix + tail
        if len(octets) != 4:
            raise URLPolicyError(f"bad IPv4 short form {host!r}")

    dotted = ".".join(str(o) for o in octets)
    # must re-parse cleanly as an IPv4 address
    try:
        ipaddress.IPv4Address(dotted)
    except ValueError as exc:
        raise URLPolicyError(f"bad IPv4 encoding {host!r}") from exc
    return dotted


# ---------------------------------------------------------------------------
# IP policy
# ---------------------------------------------------------------------------

def ip_is_forbidden(ip: str) -> bool:
    """True if the IP is private / reserved / special / not public.

    Covers: private ranges, loopback, link-local, CGNAT (100.64/10),
    multicast, reserved, IPv4-mapped IPv6 (which embeds any IPv4), IPv6
    ULA, IPv6 link-local, unspecified (including 0.0.0.0 and ::), and
    cloud metadata ranges (169.254.169.254 is link-local already; AWS
    IPv6 fd00:ec2::32 family is ULA; extra explicit ranges kept for
    clarity).
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # not even an IP -> treat as forbidden

    if addr.is_private:
        return True
    if addr.is_loopback:
        return True
    if addr.is_link_local:
        return True
    if addr.is_multicast:
        return True
    if addr.is_reserved:
        return True
    if addr.is_unspecified:
        return True
    if addr.is_global is False:  # catches CGNAT, broadcast, etc.
        return True

    # IPv4-mapped IPv6 addresses embed an IPv4 address; judge the embedded one.
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        return ip_is_forbidden(str(mapped))

    # 6to4 / Teredo embed IPv4 too.
    sixtofour = getattr(addr, "sixtofour", None)
    if sixtofour is not None:
        return ip_is_forbidden(str(sixtofour))
    teredo = getattr(addr, "teredo", None)
    if teredo is not None:
        return ip_is_forbidden(str(teredo))

    # Cloud metadata endpoints (AWS/GCP/Azure) as explicit ranges.
    text = addr.exploded
    if text.startswith(("169.254.", "fd00:ec2:", "fd0e:ec2:")):
        return True
    return False


BLOCKED_IP_PREFIXES = (  # documented, checked explicitly for tests
    "0.0.0.0", "10.", "127.", "169.254.", "172.16.", "172.17.", "172.18.",
    "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.",
    "172.31.", "192.168.", "100.64.", "198.18.", "224.", "240.",
)


def policy_violation_reason(ip: str) -> Optional[str]:
    """Human-readable reason an IP is blocked, or None if allowed."""
    if not ip_is_forbidden(ip):
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "not a valid IP address"
    if addr.is_loopback:
        return "loopback address"
    if addr.is_link_local:
        return "link-local address"
    if addr.is_private:
        return "private address"
    if addr.is_multicast:
        return "multicast address"
    if addr.is_reserved:
        return "reserved address"
    if addr.is_unspecified:
        return "unspecified address (0.0.0.0/::)"
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        return f"IPv4-mapped IPv6 embedding forbidden IPv4 {mapped}"
    return "non-global address (CGNAT/broadcast/other non-public range)"


def _fixture_ip_allowed(ip: str) -> bool:
    """Loopback only (and only in fixture mode): 127.0.0.0/8 and ::1.

    Fixture/test mode needs a local server on 127.0.0.1; allowing any
    other private/link-local range would defeat SSRF protections exactly
    where the test server follows attacker-controlled redirects.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_loopback


def _check_ip_policy(ip: str, allow_private: bool) -> Optional[str]:
    """Return violation reason under the active mode.

    Production: every forbidden IP is rejected. Fixture mode
    (allow_private): loopback is permitted (local test server), all other
    forbidden ranges — link-local, CGNAT, cloud metadata, other private
    nets — remain rejected.
    """
    reason = policy_violation_reason(ip)
    if reason is None:
        return None
    if allow_private and _fixture_ip_allowed(ip):
        return None
    return reason


# ---------------------------------------------------------------------------
# URL parsing / validation
# ---------------------------------------------------------------------------

@dataclass
class ParsedTarget:
    """A validated URL, ready for pinned DNS resolution."""
    scheme: str
    host: str            # normalized hostname (IDN -> punycode, lowercased)
    host_display: str    # original host spelling for the Host header
    port: int
    path: str            # always starts with "/"
    original_url: str
    is_ip_literal: bool
    decoded_alt_ip: Optional[str] = None  # set when host used alt encoding

    def netloc(self) -> str:
        if (self.scheme, self.port) in (("http", 80), ("https", 443)):
            return self.host
        return f"{self.host}:{self.port}"

    def url(self) -> str:
        return urlunsplit((self.scheme, self.netloc(), self.path, "", ""))


def _reject_userinfo(netloc: str) -> None:
    if "@" in netloc:
        raise URLPolicyError(
            "userinfo in URL rejected (credentials must not be embedded in URLs)"
        )


def validate_url(url: str, allow_private: bool = False) -> ParsedTarget:
    """Validate a URL against the network policy.

    Returns a :class:`ParsedTarget`. Raises :class:`URLPolicyError` with a
    human-readable reason on any violation. ``allow_private`` is used ONLY
    by tests and local fixture mode (the local test server binds 127.0.0.1);
    production scans always run with it False.
    """
    if not isinstance(url, str) or not url.strip():
        raise URLPolicyError("empty URL")

    # Strip ASCII control characters / whitespace before parsing.
    cleaned = url.strip().strip("  ﻿")
    if not cleaned:
        raise URLPolicyError("empty URL after trimming")
    if any(ord(c) < 0x20 for c in cleaned):
        raise URLPolicyError("control characters in URL")

    # Reject backslashes: they are not valid URL separators and browsers
    # treat them as '/', which causes path confusion.
    if "\\" in cleaned:
        raise URLPolicyError("backslash in URL")

    try:
        parts = urlsplit(cleaned)
    except ValueError as exc:
        raise URLPolicyError(f"unparseable URL: {exc}") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLPolicyError(
            f"scheme {scheme!r} not allowed (only http/https)"
        )

    _reject_userinfo(parts.netloc)

    host = parts.hostname
    if not host:
        raise URLPolicyError("URL has no host")

    # Port validation (explicit or default).
    try:
        port = parts.port
    except ValueError as exc:
        raise URLPolicyError(f"invalid port: {exc}") from exc
    if port is None:
        port = DEFAULT_PORT[scheme]
    if port not in ALLOWED_PORTS and not allow_private:
        # Non-80/443 ports are ONLY permitted in fixture/test mode
        # (allow_private), which is additionally restricted to private
        # loopback targets; production scans allow 80/443 exclusively.
        raise URLPolicyError(
            f"port {port} not allowed (only 80/443)"
        )

    # If the scheme is https, warn about port 80 and vice versa? No:
    # policy is simply scheme+port pairs as above; https on 80 is odd but
    # harmless, and some servers do it. Allowed.

    # Host normalization ------------------------------------------------
    is_ip_literal = False
    decoded_alt = None
    try:
        # First: is it already a plain IP literal?
        ip_obj = ipaddress.ip_address(host)
        is_ip_literal = True
        normalized_host = ip_obj.compressed
        # IPv6 literals in URLs use brackets; keep canonical compressed form.
        if isinstance(ip_obj, ipaddress.IPv6Address):
            normalized_host = ip_obj.compressed  # e.g. 2001:db8::1
    except ValueError:
        # Not a plain IP. Check alternative IPv4 encodings BEFORE resolution.
        decoded = decode_alt_ipv4(host)
        if decoded is not None:
            is_ip_literal = True
            decoded_alt = decoded
            normalized_host = decoded
        else:
            # Plain hostname: normalize case and IDN.
            host_lc = host.lower()
            if not host_lc.isascii():
                try:
                    normalized_host = idna.encode(host_lc).decode("ascii")
                except idna.IDNAError as exc:
                    raise URLPolicyError(f"invalid IDN host {host!r}: {exc}") from exc
            else:
                if len(host_lc) > 253:
                    raise URLPolicyError("hostname longer than 253 chars")
                if not re.fullmatch(r"[a-z0-9._-]+", host_lc):
                    raise URLPolicyError(f"invalid hostname characters in {host!r}")
                normalized_host = host_lc
            # A trailing dot (FQDN root) is fine for DNS but strip for Host hdr.
            normalized_host = normalized_host.rstrip(".")

    # IP literal policy: must be a public, authorized address (fixture
    # mode permits loopback only, for the local test server).
    if is_ip_literal:
        reason = _check_ip_policy(normalized_host, allow_private)
        if reason:
            raise URLPolicyError(f"target IP is blocked: {reason}")

    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    # Fragment/query are dropped (we never need them; prevents odd tricks).
    # Keep the path exactly as given otherwise.

    return ParsedTarget(
        scheme=scheme,
        host=normalized_host,
        host_display=host,
        port=port,
        path=path,
        original_url=url,
        is_ip_literal=is_ip_literal,
        decoded_alt_ip=decoded_alt,
    )


# ---------------------------------------------------------------------------
# DNS resolution with pinning
# ---------------------------------------------------------------------------

@dataclass
class ResolvedTarget:
    """A validated URL plus its DNS-pinned connection addresses."""
    target: ParsedTarget
    ips: list = field(default_factory=list)  # all validated A/AAAA records
    pinned_ip: str = ""                      # the IP connections dial to

    @property
    def scheme(self):
        return self.target.scheme

    @property
    def port(self):
        return self.target.port

    @property
    def host(self):
        return self.target.host

    @property
    def path(self):
        return self.target.path


def resolve_target(target: ParsedTarget, resolver=None,
                   allow_private: bool = False) -> ResolvedTarget:
    """Resolve DNS ONCE and validate every A/AAAA record.

    For IP-literal hosts no DNS query is made. Every returned address must
    pass the IP policy; a single forbidden record blocks the whole host
    (this also stops DNS rebinding to a mixed record set).
    """
    if target.is_ip_literal:
        if target.decoded_alt_ip:
            ip = target.decoded_alt_ip
        else:
            ip = target.host
        reason = _check_ip_policy(ip, allow_private)
        if reason:
            raise URLPolicyError(f"target IP is blocked: {reason}")
        return ResolvedTarget(target=target, ips=[ip], pinned_ip=ip)

    # Hostname: resolve once, validate all records.
    addrinfos = None
    if resolver is not None:
        addrinfos = resolver(target.host, target.port)
    else:
        try:
            addrinfos = socket.getaddrinfo(
                target.host, target.port, proto=socket.IPPROTO_TCP
            )
        except socket.gaierror as exc:
            raise DNSResolutionError(
                f"DNS resolution failed for {target.host!r}: {exc}"
            ) from exc

    if not addrinfos:
        raise DNSResolutionError(f"no DNS records for {target.host!r}")

    ips: list[str] = []
    for family, _stype, _proto, _canonname, sockaddr in addrinfos:
        ip = sockaddr[0]
        if family == socket.AF_INET6 and ip.startswith("::ffff:"):
            # getaddrinfo can return v4-mapped v6; normalize to the v4.
            embedded = ip.split("::ffff:")[1] or "0.0.0.0"
            try:
                embedded_ip = ipaddress.IPv4Address(embedded)
                ip = str(embedded_ip)
            except ValueError:
                pass
        if ip not in ips:
            ips.append(ip)

    if not ips:
        raise DNSResolutionError(f"no usable DNS records for {target.host!r}")

    for ip in ips:
        reason = _check_ip_policy(ip, allow_private)
        if reason:
            raise DNSPolicyError(
                f"DNS record for {target.host!r} is blocked: {ip} ({reason})"
            )

    # Pin the first validated public address.
    return ResolvedTarget(target=target, ips=ips, pinned_ip=ips[0])


def resolve_url(url: str, resolver=None, allow_private=False) -> ResolvedTarget:
    """Convenience: validate then resolve a URL."""
    target = validate_url(url, allow_private=allow_private)
    return resolve_target(target, resolver=resolver, allow_private=allow_private)


# ---------------------------------------------------------------------------
# Pinned connections
# ---------------------------------------------------------------------------

def create_ssl_context() -> ssl.SSLContext:
    """Verified TLS context: system CA bundle, SNI, no compression."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    # TLS 1.2 minimum; maximum left at the library default (highest).
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except (AttributeError, ValueError):
        pass
    return ctx


def pinned_connect(resolved: ResolvedTarget, timeout: float,
                   ssl_ctx: Optional[ssl.SSLContext] = None,
                   sni_hostname: Optional[str] = None):
    """Open a TCP connection to the PINNED IP, keeping Host/SNI semantics.

    The Host header (authority) stays the original hostname so the remote
    vhost serves the right site; SNI likewise uses the hostname, not the IP.
    Returns an SSL socket or plain socket already connected.
    """
    ip = resolved.pinned_ip
    is_v6 = ":" in ip
    family = socket.AF_INET6 if is_v6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, resolved.port))
        if resolved.scheme == "https":
            ctx = ssl_ctx or create_ssl_context()
            hostname = sni_hostname or resolved.target.host
            ssock = ctx.wrap_socket(sock, server_hostname=hostname)
            return ssock
        return sock
    except OSError:
        sock.close()
        raise


def parse_location(current: ParsedTarget, location: str) -> str:
    """Resolve a redirect Location against the current URL.

    Returns an absolute URL string for re-validation. Relative and
    scheme-relative locations are resolved against the current origin.
    """
    if not location:
        raise URLPolicyError("empty redirect Location")
    location = location.strip()
    if any(ord(c) < 0x20 for c in location):
        raise URLPolicyError("control characters in redirect Location")
    if "\\" in location:
        raise URLPolicyError("backslash in redirect Location")

    if "://" in location:
        return location
    if location.startswith("//"):
        # scheme-relative: inherit current scheme
        return f"{current.scheme}:{location}"
    if location.startswith("/"):
        return urlunsplit((current.scheme, current.netloc(), location, "", ""))
    # path-relative
    base_path = current.path or "/"
    base_dir = base_path.rsplit("/", 1)[0] or "/"
    # strip query/fragment of base
    merged = f"{base_dir}/{location}" if not location.startswith("/") else location
    return urlunsplit((current.scheme, current.netloc(), merged, "", ""))
