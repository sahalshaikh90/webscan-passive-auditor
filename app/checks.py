"""checks — the fixed passive check set (11 checks, deterministic).

All checks are passive: they only inspect fetched response headers, body
text, TLS peer metadata, and small well-known files. No exploitation, no
brute forcing, no fuzzing, no intrusive requests beyond fetching the
target page, robots.txt and security.txt once each.

Each check is a function taking a ScanContext and returning Findings via
the deterministic rule registry. Severities are fixed per rule; the only
laddered severities (TLS expiry) are deterministic date arithmetic.
"""

from __future__ import annotations

import re
import ssl
import time
from datetime import datetime, timezone
from typing import Optional

from . import findings as F
from .findings import FindingFactory, Evidence


SECURITY_HEADERS = ("content-security-policy", "strict-transport-security",
                    "x-content-type-options", "x-frame-options",
                    "referrer-policy", "permissions-policy")

TRACKED_RULES = {
    "security-headers": "HDR",
    "hsts": "HSTS",
    "csp": "CSP",
    "cookies": "CKE",
    "tls": "TLS",
    "cors": "COR",
    "mixed-content": "MIX",
    "sri": "SRI",
    "banners": "BAN",
    "robots": "ROB",
    "securitytxt": "SEC",
}


class ScanContext:
    """Everything the checks may look at. Built by the scanner engine."""

    def __init__(self, url, page: Optional[object], robots=None,
                 security_txt=None, factory: Optional[FindingFactory] = None,
                 scan_url: str = "", request_log: Optional[list] = None):
        self.url = url
        self.page = page            # safeclient.FetchResult or None
        self.robots = robots        # FetchResult or None
        self.security_txt = security_txt
        self.factory = factory or FindingFactory()
        self.scan_url = scan_url or url
        self.request_log = request_log or []

    def ev(self, source, kind, name, value="", status=None):
        return self.factory.evidence(source, kind, name, value, status)


# ---------------------------------------------------------------------------
# 1. Security headers
# ---------------------------------------------------------------------------

def check_security_headers(ctx: ScanContext) -> list:
    page = ctx.page
    if page is None or not getattr(page, "status", 0) or page.status < 200:
        return []
    out = []
    # CSP
    if not page.header("content-security-policy"):
        out.append(ctx.factory.finding(
            "HDR-001",
            [ctx.ev("header", "missing-header", "content-security-policy",
                    "", page.status)],
            url=ctx.scan_url))
    else:
        out.extend(_csp_findings(ctx, page))
    # HSTS
    if page.url.startswith("https"):
        hsts = page.header("strict-transport-security")
        if not hsts:
            out.append(ctx.factory.finding(
                "HDR-002",
                [ctx.ev("header", "missing-header",
                        "strict-transport-security", "", page.status)],
                url=ctx.scan_url))
        else:
            out.extend(_hsts_findings(ctx, page, hsts))
    # X-Content-Type-Options
    if not page.header("x-content-type-options"):
        out.append(ctx.factory.finding(
            "HDR-003",
            [ctx.ev("header", "missing-header",
                    "x-content-type-options", "", page.status)],
            url=ctx.scan_url))
    # X-Frame-Options (skipped when CSP frame-ancestors present)
    csp = page.header("content-security-policy")
    has_frame_ancestors = bool(csp) and "frame-ancestors" in csp
    if not page.header("x-frame-options") and not has_frame_ancestors:
        out.append(ctx.factory.finding(
            "HDR-004",
            [ctx.ev("header", "missing-header", "x-frame-options",
                    "", page.status)],
            url=ctx.scan_url))
    return out


def _hsts_findings(ctx, page, hsts_value: str) -> list:
    out = []
    m = re.search(r"max-age=(\d+)", hsts_value, re.I)
    if m:
        age = int(m.group(1))
        if age < 15768000:  # 6 months
            out.append(ctx.factory.finding(
                "HSTS-001",
                [ctx.ev("header", "value", "strict-transport-security",
                        hsts_value, page.status)],
                url=ctx.scan_url,
                description_extra=f"max-age is {age} seconds."))
        if "includesubdomains" not in hsts_value.lower():
            out.append(ctx.factory.finding(
                "HSTS-002",
                [ctx.ev("header", "value", "strict-transport-security",
                        hsts_value, page.status)],
                url=ctx.scan_url))
    else:
        out.append(ctx.factory.finding(
            "HSTS-001",
            [ctx.ev("header", "value", "strict-transport-security",
                    hsts_value, page.status)],
            url=ctx.scan_url,
            description_extra="No max-age directive found."))
    return out


def _csp_findings(ctx, page) -> list:
    csp = page.header("content-security-policy")
    out = []
    if "unsafe-inline" in csp:
        out.append(ctx.factory.finding(
            "CSP-001",
            [ctx.ev("header", "value", "content-security-policy",
                    csp, page.status)],
            url=ctx.scan_url))
    if "unsafe-eval" in csp:
        out.append(ctx.factory.finding(
            "CSP-002",
            [ctx.ev("header", "value", "content-security-policy",
                    csp, page.status)],
            url=ctx.scan_url))
    if re.search(r"[a-z-]+-\s*src\s+[^\s;]*\*", csp, re.I):
        out.append(ctx.factory.finding(
            "CSP-003",
            [ctx.ev("header", "value", "content-security-policy",
                    csp, page.status)],
            url=ctx.scan_url))
    if not re.search(r"(default|script)-src", csp, re.I):
        out.append(ctx.factory.finding(
            "CSP-004",
            [ctx.ev("header", "value", "content-security-policy",
                    csp, page.status)],
            url=ctx.scan_url))
    return out


# ---------------------------------------------------------------------------
# 2. Cookies
# ---------------------------------------------------------------------------

def check_cookies(ctx: ScanContext) -> list:
    page = ctx.page
    if page is None or not getattr(page, "status", 0) or page.status < 200:
        return []
    out = []
    is_https = page.url.startswith("https")
    for cookie in page.header_all("set-cookie"):
        lower = cookie.lower()
        ev = ctx.ev("header", "value", "set-cookie", cookie, page.status)
        if is_https and "secure" not in lower:
            out.append(ctx.factory.finding("CKE-001", [ev], url=ctx.scan_url))
        if "httponly" not in lower:
            out.append(ctx.factory.finding("CKE-002", [ev], url=ctx.scan_url))
        if "samesite" not in lower:
            out.append(ctx.factory.finding("CKE-003", [ev], url=ctx.scan_url))
    return out


# ---------------------------------------------------------------------------
# 3. TLS / certificate expiry
# ---------------------------------------------------------------------------

def check_tls(ctx: ScanContext) -> list:
    page = ctx.page
    if page is None:
        return []
    if not getattr(page, "tls_peer_cert", None):
        return []  # plain HTTP: no TLS to inspect; HTTP protocol finding elsewhere
    cert = page.tls_peer_cert
    out = []
    not_after = _cert_not_after(cert)
    if not_after:
        days_left = (not_after - datetime.now(timezone.utc)).total_seconds() / 86400
        if days_left < 0:
            out.append(ctx.factory.finding(
                "TLS-003",
                [ctx.ev("tls", "cert-expiry", "notAfter",
                        not_after.isoformat())],
                url=ctx.scan_url,
                description_extra=f"Expired {abs(days_left):.0f} days ago."))
        elif days_left <= 30:
            out.append(ctx.factory.finding(
                "TLS-001",
                [ctx.ev("tls", "cert-expiry", "notAfter",
                        not_after.isoformat())],
                url=ctx.scan_url,
                description_extra=f"{days_left:.0f} days to expiry."))
        elif days_left <= 90:
            out.append(ctx.factory.finding(
                "TLS-002",
                [ctx.ev("tls", "cert-expiry", "notAfter",
                        not_after.isoformat())],
                url=ctx.scan_url,
                description_extra=f"{days_left:.0f} days to expiry."))
    san_ok, san_names = _cert_covers_host(cert, _host_of(page.url))
    if not san_ok:
        out.append(ctx.factory.finding(
            "TLS-004",
            [ctx.ev("tls", "cert-san", "subjectAltName",
                    ", ".join(san_names)[:200])],
            url=ctx.scan_url,
            description_extra=f"Scanned host not in SAN: {_host_of(page.url)}"))
    tls_version = getattr(page, "tls_version", "")
    if tls_version and _version_below_tls12(tls_version):
        out.append(ctx.factory.finding(
            "TLS-005",
            [ctx.ev("tls", "protocol-version", "TLS", tls_version)],
            url=ctx.scan_url))
    return out


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit
    return (urlsplit(url).hostname or "").lower()


def _version_below_tls12(tls_version: str) -> bool:
    m = re.search(r"TLSv?(\d)\.(\d)", tls_version or "")
    if not m:
        return False
    major, minor = int(m.group(1)), int(m.group(2))
    return (major, minor) < (1, 2)


def _cert_not_after(cert: dict) -> Optional[datetime]:
    """Peer cert dict from ssl (getpeercert) uses %b %d %H:%M:%S %Y %Z."""
    raw = cert.get("notAfter")
    if not raw:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dt = datetime.strptime(raw, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _cert_covers_host(cert: dict, host: str) -> tuple:
    sans = []
    for type_, value in cert.get("subjectAltName", ()):
        if type_ == "DNS":
            sans.append(value)
    if not sans:
        # fall back to CN
        for rdn in cert.get("subject", ()):
            for key, value in rdn:
                if key == "commonName":
                    sans.append(value)
    if not sans:
        return False, sans
    for name in sans:
        if _host_matches(host, name):
            return True, sans
    return False, sans


def _host_matches(host: str, pattern: str) -> bool:
    pattern = pattern.lower().strip()
    host = host.lower().strip()
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]          # ".example.com"
        if host.endswith(suffix) and "." in host[:-len(suffix)]:
            return True
    return False


# ---------------------------------------------------------------------------
# 4. CORS
# ---------------------------------------------------------------------------

def check_cors(ctx: ScanContext) -> list:
    page = ctx.page
    if page is None or page.status < 200:
        return []
    out = []
    acao = page.header("access-control-allow-origin")
    acac = page.header("access-control-allow-credentials")
    if acao and acao.strip() == "*":
        if acac and acac.strip().lower() == "true":
            out.append(ctx.factory.finding(
                "COR-001",
                [ctx.ev("header", "value", "access-control-allow-origin",
                        acao, page.status),
                 ctx.ev("header", "value",
                        "access-control-allow-credentials", acac, page.status)],
                url=ctx.scan_url))
        else:
            out.append(ctx.factory.finding(
                "COR-003",
                [ctx.ev("header", "value", "access-control-allow-origin",
                        acao, page.status)],
                url=ctx.scan_url))
    return out


# ---------------------------------------------------------------------------
# 5. Mixed content
# ---------------------------------------------------------------------------

_INSECURE_RES = re.compile(
    r"""(?:src|href)\s*=\s*["'](?:http:)//""", re.I | re.X)


def check_mixed_content(ctx: ScanContext) -> list:
    page = ctx.page
    if page is None or page.status < 200:
        return []
    if not page.url.startswith("https"):
        return []
    body = page.text(limit=500_000)
    matches = _INSECURE_RES.findall(body)
    # filter out plain http:// link citations in text (rare) — keep src/href
    if not matches:
        return []
    # Show one representative excerpt (untrusted; escaped downstream)
    m = re.search(r"""(?:src|href)\s*=\s*["'](?:http:)//[^"']*""",
                  body, re.I)
    excerpt = m.group(0)[:200] if m else ""
    return [ctx.factory.finding(
        "MIX-001",
        [ctx.ev("body", "mixed-content", "http-subresource", excerpt,
                page.status)],
        url=ctx.scan_url,
        description_extra=f"{len(matches)} insecure http:// subresource reference(s).")]


# ---------------------------------------------------------------------------
# 6. SRI
# ---------------------------------------------------------------------------

_SCRIPT_TAG = re.compile(
    r"<script\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"'][^>]*>", re.I)
_LINK_TAG = re.compile(
    r"<link\b[^>]*\bhref\s*=\s*[\"']([^\"']+)[\"'][^>]*>", re.I)


def check_sri(ctx: ScanContext) -> list:
    page = ctx.page
    if page is None or page.status < 200:
        return []
    body = page.text(limit=500_000)
    out = []
    for m in _SCRIPT_TAG.finditer(body):
        tag = m.group(0)
        src = m.group(1)
        if not src.startswith(("http:", "https:")) and "://" in src:
            continue
        if not src.startswith(("http://", "https://")):
            continue  # same-origin/local paths: SRI optional
        if "integrity=" not in tag.lower():
            out.append(ctx.factory.finding(
                "SRI-001",
                [ctx.ev("body", "script-src", "src", src[:200], page.status)],
                url=ctx.scan_url))
    for m in _LINK_TAG.finditer(body):
        tag = m.group(0)
        href = m.group(1)
        if "stylesheet" not in tag.lower():
            continue
        if not href.startswith(("http://", "https://")):
            continue
        if "integrity=" not in tag.lower():
            out.append(ctx.factory.finding(
                "SRI-002",
                [ctx.ev("body", "link-href", "href", href[:200], page.status)],
                url=ctx.scan_url))
    return out


# ---------------------------------------------------------------------------
# 7. Banners
# ---------------------------------------------------------------------------

def check_banners(ctx: ScanContext) -> list:
    page = ctx.page
    if page is None or page.status < 200:
        return []
    out = []
    server = page.header("server")
    if server and re.search(r"\d", server):
        out.append(ctx.factory.finding(
            "BAN-001",
            [ctx.ev("header", "value", "server", server, page.status)],
            url=ctx.scan_url))
    xpb = page.header("x-powered-by")
    if xpb:
        out.append(ctx.factory.finding(
            "BAN-002",
            [ctx.ev("header", "value", "x-powered-by", xpb, page.status)],
            url=ctx.scan_url))
    return out


# ---------------------------------------------------------------------------
# 8. robots.txt
# ---------------------------------------------------------------------------

_PRIVATE_PATH = re.compile(
    r"(admin|internal|backup|config|\.git|\.env|secret|staging|debug)",
    re.I)


def check_robots(ctx: ScanContext) -> list:
    robots = ctx.robots
    out = []
    if robots is None or robots.status == 404 or robots.status == 0:
        out.append(ctx.factory.finding(
            "ROB-001",
            [ctx.ev("robots.txt", "missing", "robots.txt", "",
                    getattr(robots, "status", 0) or 0)],
            url=ctx.scan_url))
        return out
    if robots.status == 200:
        text = robots.text(limit=100_000)
        private = []
        for line in text.splitlines():
            if line.strip().lower().startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path and _PRIVATE_PATH.search(path):
                    private.append(path)
        if private:
            out.append(ctx.factory.finding(
                "ROB-002",
                [ctx.ev("robots.txt", "disallow", "private-path",
                        "; ".join(private)[:200], robots.status)],
                url=ctx.scan_url,
                description_extra="Disallow entries reference private-looking paths."))
    return out


# ---------------------------------------------------------------------------
# 9. security.txt
# ---------------------------------------------------------------------------

def check_security_txt(ctx: ScanContext) -> list:
    sec = ctx.security_txt
    if sec is None or sec.status == 404 or sec.status == 0:
        return [ctx.factory.finding(
            "SEC-001",
            [ctx.ev("security.txt", "missing", "security.txt", "",
                    getattr(sec, "status", 0) or 0)],
            url=ctx.scan_url)]
    if sec.status == 200:
        text = sec.text(limit=50_000)
        if not re.search(r"^\s*Contact:", text, re.M | re.I):
            return [ctx.factory.finding(
                "SEC-002",
                [ctx.ev("security.txt", "content", "contact",
                        "no Contact field", sec.status)],
                url=ctx.scan_url)]
    return []


# ---------------------------------------------------------------------------
# 10/11. Header inventory + response meta (informational completeness)
# ---------------------------------------------------------------------------

def check_header_inventory(ctx: ScanContext) -> list:
    """Inventory of observed security-relevant headers (info-only).

    This check never raises severity; it records which of the tracked
    security headers were observed, as evidence for the report.
    """
    page = ctx.page
    if page is None or page.status < 200:
        return []
    present = [h for h in SECURITY_HEADERS if page.header(h)]
    ev = ctx.ev("header", "inventory", "security-headers",
                "; ".join(present) if present else "none observed",
                page.status)
    return [ctx.factory.finding(
        "HDR-000",
        [ev],
        url=ctx.scan_url,
        severity_override="info",
        description_extra=(
            f"Observed: {', '.join(present) if present else 'none'}. "
            "Informational inventory for report completeness."))]


# HDR-000: synthetic informational rule used only by check_header_inventory
F.RULES["HDR-000"] = dict(
    name="Security header inventory",
    category="security-headers",
    severity="info",
    cwe="",
    remediation="See individual header findings for remediation guidance.",
)


ALL_CHECKS = (
    ("security-headers", check_security_headers),
    ("cookies", check_cookies),
    ("tls", check_tls),
    ("cors", check_cors),
    ("mixed-content", check_mixed_content),
    ("sri", check_sri),
    ("banners", check_banners),
    ("robots", check_robots),
    ("security.txt", check_security_txt),
    ("header-inventory", check_header_inventory),
)

ALL_CHECKS_TUPLE = ALL_CHECKS


def run_all_checks(ctx: ScanContext) -> list:
    """Run the fixed passive check set; errors never break the scan."""
    out = []
    for _name, fn in ALL_CHECKS:
        try:
            out.extend(fn(ctx))
        except Exception as exc:  # graceful per-check degradation
            ctx.request_log.append({
                "check": _name, "error": f"{type(exc).__name__}: {exc}",
                "ts": time.time(),
            })
    return out
