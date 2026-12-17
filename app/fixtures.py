"""fixtures — a small offline website with known, deterministic issues.

Serves, over plain HTTP on 127.0.0.1 (loopback fixture mode):

- ``/``                    insecure page (missing headers, bad cookies, mixed
                           content reference, no SRI, versioned banners)
- ``/clean``               hardened page (all headers set, safe cookies)
- ``/robots.txt``          with private Disallow paths
- ``/.well-known/security.txt``   missing Contact field
- ``/clean-robots.txt``    well-formed robots.txt
- ``/clean-well-known/security.txt``  well-formed security.txt

The scanner treats this server as the scan target via
``allow_private=True`` fixture mode (loopback only). All expected
findings are deterministic; the LLM layer is never required.
"""

from __future__ import annotations

import http.server
import socketserver
import threading
import gzip
import re


INSECURE_PAGE = b"""<!DOCTYPE html>
<html><head><title>Fixture insecure page</title>
<link rel="stylesheet" href="http://cdn.fixture.test/style.css">
</head><body>
<h1>Fixture test page</h1>
<script src="https://cdn.fixture.test/app.js"></script>
<script src="http://cdn.fixture.test/analytics.js"></script>
<img src="http://images.fixture.test/logo.png">
<a href="https://fixture.test/docs">docs</a>
</body></html>"""

CLEAN_PAGE = b"""<!DOCTYPE html>
<html><head><title>Fixture clean page</title></head><body>
<h1>Hardened fixture page</h1>
<script src="https://cdn.fixture.test/app.js" integrity="sha384-abc" crossorigin="anonymous"></script>
</body></html>"""

ROBOTS_TXT = b"""User-agent: *
Disallow: /admin/
Disallow: /internal/
Disallow: /backup.tar.gz
Allow: /
"""

# Deliberately hostile content for output-escaping tests: every value must
# arrive HTML-escaped in reports/UI, never as live markup.
XSS_COOKIE = b"<script>alert(1)</script>"

CLEAN_ROBOTS = b"""User-agent: *
Disallow:
"""

SECURITY_TXT = b"""# no Contact field (deliberately broken)
Expires: 2027-01-01T00:00:00.000Z
"""

CLEAN_SECURITY_TXT = b"""Contact: mailto:security@fixture.test
Expires: 2028-01-01T00:00:00.000Z
Preferred-Languages: en
"""


def _insecure_headers(send):
    send("Content-Security-Policy", "default-src *; script-src 'unsafe-inline' 'unsafe-eval'")
    send("Set-Cookie", "sid=abcdef0123456789; Path=/")
    send("Server", "nginx/1.18.0")
    send("X-Powered-By", "PHP/7.4.3")
    send("Access-Control-Allow-Origin", "*")
    send("Access-Control-Allow-Credentials", "true")
    send("X-Content-Type-Options", "nosniff")


def _clean_headers(send):
    send("Content-Security-Policy",
         "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'")
    send("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
    send("X-Content-Type-Options", "nosniff")
    send("X-Frame-Options", "DENY")
    send("Set-Cookie", "sid=clean9876543210; Secure; HttpOnly; SameSite=Strict")
    send("Server", "fixture")


def make_handler(gzip_ok: bool = False):
    class FixtureHandler(http.server.BaseHTTPRequestHandler):
        server_version = "FixtureHTTP/1.0"  # banner test only via headers

        def log_message(self, *a):
            pass

        def _route(self):
            path = self.path.split("?")[0]
            if path == "/":
                body, hdrs = INSECURE_PAGE, _insecure_headers
            elif path == "/clean":
                body, hdrs = CLEAN_PAGE, _clean_headers
            elif path == "/robots.txt":
                body, hdrs = ROBOTS_TXT, None
            elif path == "/clean-robots.txt":
                body, hdrs = CLEAN_ROBOTS, None
            elif path == "/.well-known/security.txt":
                body, hdrs = SECURITY_TXT, None
            elif path == "/clean-well-known/security.txt":
                body, hdrs = CLEAN_SECURITY_TXT, None
            elif path == "/xss":
                # Hostile cookie value: evidence must escape it downstream.
                body = b"<html><body>xss fixture</body></html>"
                self.send_response(200)
                self.send_header(
                    "Set-Cookie",
                    f"tracker={XSS_COOKIE.decode()}; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif path == "/gz":
                raw = gzip.compress(b"A" * 1024)
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Content-Encoding", "gzip")
                self.end_headers()
                self.wfile.write(raw)
                return
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            if hdrs:
                hdrs(self.send_header)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._route()

        def do_HEAD(self):
            self._route()

    return FixtureHandler


class FixtureServer:
    """Context manager starting the fixture site on a loopback port."""

    def __init__(self, port: int = 0):
        self.port = port
        self._srv = None
        self._thread = None

    def __enter__(self):
        self._srv = socketserver.TCPServer(("127.0.0.1", self.port),
                                           make_handler())
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever,
                                        daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
        self._srv.server_close()
        return False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"


def start_fixture(port: int = 0) -> FixtureServer:
    fs = FixtureServer(port)
    return fs.__enter__()
