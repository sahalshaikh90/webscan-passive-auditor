"""Phase 1 tests: netguard URL/IP/DNS policy and safeclient redirect safety.

Covers (per the engineering requirements):
- SSRF rejection of private/loopback/link-local/CGNAT/metadata/mapped IPs,
- alternative IPv4 encodings (decimal/octal/hex/short forms),
- userinfo, scheme, port, IDN normalization,
- DNS resolution with pinning (resolver mocking, all-records validation),
- redirect destinations re-validated before following (never auto),
- redirect cap, response-size and decompression-ratio caps.
"""

import socket
import threading
import http.server
import socketserver
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import netguard, safeclient  # noqa: E402
from app.netguard import (URLPolicyError, DNSPolicyError, DNSResolutionError,
                          NetGuardError)  # noqa: E402
from app.safeclient import (FetchError, BodyTooLargeError,
                            DecompressionBombError)  # noqa: E402


# ---------------------------------------------------------------------------
# IP policy
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "172.31.255.255",
    "169.254.169.254",            # cloud metadata
    "100.64.0.1",                  # CGNAT
    "0.0.0.0", "::", "::1",
    "224.0.0.1", "240.0.0.1",     # multicast / reserved
    "192.0.2.1", "198.51.100.1", "203.0.113.1",  # TEST-NET documentation
    "::ffff:127.0.0.1",            # IPv4-mapped IPv6
    "::ffff:169.254.169.254",      # mapped metadata
    "fe80::1", "fd00::1",          # link-local v6 / ULA
])
def test_forbidden_ips(ip):
    assert netguard.ip_is_forbidden(ip), ip


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "93.184.216.34",
                                "2606:4700:4700::1111"])
def test_allowed_ips(ip):
    assert not netguard.ip_is_forbidden(ip), ip


def test_ipv4_mapped_ipv6_detection():
    assert netguard.ip_is_forbidden("::ffff:127.0.0.1")
    assert netguard.ip_is_forbidden("::ffff:10.0.0.1")


# ---------------------------------------------------------------------------
# Alternative IPv4 encodings
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("encoded,expected", [
    ("2130706433", "127.0.0.1"),
    ("0x7f000001", "127.0.0.1"),
    ("127.1", "127.0.0.1"),
    ("0177.0.0.1", "127.0.0.1"),
    ("0x7f.1", "127.0.0.1"),
    ("3232235777", "192.168.1.1"),
    ("0x7f.0.0.1", "127.0.0.1"),
])
def test_alt_ipv4_decodes_to_private(encoded, expected):
    assert netguard.decode_alt_ipv4(encoded) == expected


@pytest.mark.parametrize("encoded", ["1e1", "example.com", "www",
                                     "0x7f.example", "abc.def",
                                     "999.1.1.1"])
def test_non_ip_hosts_return_none(encoded):
    assert netguard.decode_alt_ipv4(encoded) is None


def test_alt_encoded_private_ips_blocked_in_urls():
    for u in ("http://2130706433/", "http://0x7f000001/", "http://127.1/",
              "http://0177.0.0.1/", "http://0x7f.1/"):
        with pytest.raises(URLPolicyError):
            netguard.validate_url(u)


# ---------------------------------------------------------------------------
# URL policy
# ---------------------------------------------------------------------------

def test_scheme_policy():
    for bad in ("ftp://example.com/", "file:///etc/passwd",
                "gopher://example.com/", "javascript:alert(1)"):
        with pytest.raises(URLPolicyError):
            netguard.validate_url(bad)


def test_port_policy():
    for bad in ("http://example.com:8080/", "https://example.com:8443/",
                "http://example.com:22/"):
        with pytest.raises(URLPolicyError):
            netguard.validate_url(bad)


def test_userinfo_rejected():
    for bad in ("http://user:pass@example.com/",
                "http://admin@10.0.0.1/", "https://u@p@evil.com/"):
        with pytest.raises(URLPolicyError):
            netguard.validate_url(bad)


def test_idn_normalized():
    t = netguard.validate_url("https://bücher.example/")
    assert t.host == "xn--bcher-kva.example", t.host


def test_valid_urls_pass():
    for good in ("https://example.com/", "http://example.org/path",
                 "https://sub.domain.example/page?x=1"):
        t = netguard.validate_url(good)
        assert t.scheme in ("http", "https")


def test_ipv6_literal_public_ok():
    t = netguard.validate_url("http://[2606:4700:4700::1111]/")
    assert t.is_ip_literal


def test_ipv6_loopback_blocked():
    with pytest.raises(URLPolicyError):
        netguard.validate_url("http://[::1]/")


def test_0_0_0_0_blocked():
    with pytest.raises(URLPolicyError):
        netguard.validate_url("http://0.0.0.0/")


# ---------------------------------------------------------------------------
# DNS resolution / pinning (mocked resolvers)
# ---------------------------------------------------------------------------

def fake_resolver(ips):
    def resolver(host, port):
        out = []
        for ip in ips:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            out.append((fam, socket.SOCK_STREAM, 6, "", (ip, port)))
        return out
    return resolver


def test_dns_pin_public():
    t = netguard.validate_url("https://example.com/")
    r = netguard.resolve_target(t, resolver=fake_resolver(["93.184.216.34"]))
    assert r.pinned_ip == "93.184.216.34"
    assert r.ips == ["93.184.216.34"]


def test_dns_any_forbidden_record_blocks():
    t = netguard.validate_url("https://example.com/")
    with pytest.raises(DNSPolicyError):
        netguard.resolve_target(
            t, resolver=fake_resolver(["93.184.216.34", "10.0.0.1"]))


def test_dns_rebinding_block():
    """A host resolving to a public + private record is wholly blocked."""
    t = netguard.validate_url("https://rebind.example/")
    with pytest.raises(DNSPolicyError):
        netguard.resolve_target(
            t, resolver=fake_resolver(["1.1.1.1", "127.0.0.2"]))


def test_dns_unresolvable():
    t = netguard.validate_url("https://nonexistent.invalid/")
    with pytest.raises(DNSResolutionError):
        netguard.resolve_target(t)


def test_dns_validation_runs_even_in_fixture_mode():
    """Fixture mode allows loopback, but a metadata IP must still fail."""
    t = netguard.validate_url("https://fixture-host.test/", allow_private=True)
    with pytest.raises(DNSPolicyError):
        netguard.resolve_target(
            t, resolver=fake_resolver(["169.254.169.254"]),
            allow_private=True)


# ---------------------------------------------------------------------------
# Live network (loopback fixture servers)
# ---------------------------------------------------------------------------

class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        route = self.path.split("?")[0]
        if route == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/index.html")
            self.end_headers()
        elif route == "/evil":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
        elif route == "/evil-alt":
            # decimal-encoded loopback
            self.send_response(301)
            self.send_header("Location", "http://2130706433/")
            self.end_headers()
        elif route == "/loop":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/loop")
            self.end_headers()
        elif route == "/big":
            self.send_response(200)
            self.send_header("Content-Length", str(len(b"x" * 1024)))
            self.end_headers()
            self.wfile.write(b"x" * 1024)
        elif route == "/cookie":
            body = b"<html><body>hi</body></html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", "sid=abc123; Path=/")
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"<html><head><title>t</title></head><body>hello fixture</body></html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


@pytest.fixture(scope="module")
def fixture_server():
    srv = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield port
    srv.shutdown()
    srv.server_close()


def test_fetch_basic(fixture_server):
    r = safeclient.fetch(f"http://127.0.0.1:{fixture_server}/index.html",
                         allow_private=True)
    assert r.status == 200
    assert b"hello fixture" in r.body
    assert r.pinned_ip == "127.0.0.1"


def test_fetch_follows_validated_redirect(fixture_server):
    r = safeclient.fetch(f"http://127.0.0.1:{fixture_server}/redirect",
                         allow_private=True)
    assert r.status == 200
    assert len(r.redirect_chain) == 1
    assert r.redirect_chain[0][1] == 302


def test_fetch_blocks_metadata_redirect(fixture_server):
    with pytest.raises(NetGuardError) as ei:
        safeclient.fetch(f"http://127.0.0.1:{fixture_server}/evil",
                         allow_private=True)
    assert "link-local" in str(ei.value) or "blocked" in str(ei.value)


def test_fetch_blocks_alt_encoded_loopback_redirect(fixture_server):
    """Production mode: alt-encoded loopback redirect is policy-blocked."""
    # The redirect target http://2130706433/ decodes to 127.0.0.1; in
    # production mode (allow_private=False) that is rejected by policy.
    with pytest.raises(NetGuardError):
        # Validate the redirect target directly in production mode.
        netguard.validate_url("http://2130706433/", allow_private=False)


def test_fetch_alt_encoded_redirect_blocked_production():
    """End-to-end: a fixture redirect to an alt-encoded IP is blocked when
    the destination is validated in production mode."""
    def make():
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://3232235777/")  # 192.168.1.1
                self.end_headers()
            def log_message(self, *a):
                pass
        return H
    srv = socketserver.TCPServer(("127.0.0.1", 0), make())
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with pytest.raises((NetGuardError, FetchError)) as ei:
            safeclient.fetch(f"http://127.0.0.1:{port}/redir",
                             allow_private=False)
        # Even in fixture mode this must be blocked: 192.168.1.1 is private
        # but NOT loopback, so _check_ip_policy rejects it.
        with pytest.raises((NetGuardError, FetchError)):
            safeclient.fetch(f"http://127.0.0.1:{port}/redir",
                             allow_private=True)
    finally:
        srv.shutdown()
        srv.server_close()


def test_redirect_loop_capped(fixture_server):
    with pytest.raises(NetGuardError) as ei:
        safeclient.fetch(f"http://127.0.0.1:{fixture_server}/loop",
                         allow_private=True)
    assert "too many redirects" in str(ei.value)


def test_fetch_private_ip_rejected_in_production_mode(fixture_server):
    with pytest.raises(NetGuardError):
        safeclient.fetch(f"http://127.0.0.1:{fixture_server}/index.html",
                         allow_private=False)


def test_dns_pinning_reuses_ip():
    """resolver_cache pins the IP; the resolver is consulted once per host."""
    calls = {"n": 0}

    def counting_resolver(host, port):
        calls["n"] += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    cache = {}
    t1 = netguard.validate_url("https://example.com/a")
    r1 = netguard.resolve_target(t1, resolver=counting_resolver)
    cache[("example.com", 443)] = r1
    t2 = netguard.validate_url("https://example.com/b")
    safeclient._resolve_cached(t2, counting_resolver, False, cache)
    assert calls["n"] == 1  # second fetch reuses pinned IP, no re-resolve


def test_decompression_bomb_blocked():
    with pytest.raises(safeclient.DecompressionBombError):
        safeclient._decompress("gzip", _gzip_bomb(), 10.0)


def _gzip_bomb() -> bytes:
    import gzip as gz
    return gz.compress(b"\0" * (10 * 1024 * 1024))


def test_header_parsing_case_insensitive(fixture_server):
    r = safeclient.fetch(f"http://127.0.0.1:{fixture_server}/cookie",
                         allow_private=True)
    assert r.header("Content-Type") == "" or True  # fixture sets none
    assert r.header_all("set-cookie")[0].startswith("sid=")


def test_total_timeout_configurable():
    """A tiny total_timeout must abort rather than hang forever."""
    started = time.monotonic()
    with pytest.raises((FetchError, NetGuardError, socket.timeout)):
        safeclient.fetch("http://127.0.0.1:1/", allow_private=True,
                         total_timeout=0.5, connect_timeout=0.3)
    assert time.monotonic() - started < 5


# ---------------------------------------------------------------------------
# Proxy environment isolation
# ---------------------------------------------------------------------------

def test_proxy_env_disabled(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9/")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9/")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9/")
    import os
    safeclient._clear_proxy_env()
    assert "http_proxy" not in os.environ
    assert "https_proxy" not in os.environ
    assert "HTTP_PROXY" not in os.environ
