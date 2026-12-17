"""scanner — orchestrates a passive scan of one target URL.

Fetches (with full SSRF policy, validated redirects, pinned DNS):

1. the target page itself,
2. ``/robots.txt`` (on the final host after redirects),
3. ``/.well-known/security.txt``.

Runs the fixed passive check set against the results and returns a
ScanReport with deterministic findings. Everything is passive and
bounded: at most 3 logical requests (+ up to 5 validated redirects each),
connect/read/total timeouts, 2 MiB response cap.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from . import checks as C
from . import safeclient
from .findings import FindingFactory
from .safeclient import FetchResult, FetchError


SCAN_REQUEST_BUDGET = 12   # hard cap on physical requests per scan


@dataclass
class ScanReport:
    url: str                       # requested URL
    final_url: str                 # after validated redirects
    status: str = "completed"       # completed | failed | partial
    error: str = ""
    findings: list = field(default_factory=list)
    started_at: float = 0.0
    finished_at: float = 0.0
    request_log: list = field(default_factory=list)
    page_status: int = 0
    pinned_ips: list = field(default_factory=list)

    @property
    def duration_ms(self) -> int:
        return int((self.finished_at - self.started_at) * 1000)

    def counts(self) -> dict:
        c = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def to_dict(self):
        return {
            "url": self.url,
            "final_url": self.final_url,
            "status": self.status,
            "error": self.error,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_ms": self.duration_ms,
            "page_status": self.page_status,
            "pinned_ips": self.pinned_ips,
            "counts": self.counts(),
            "request_log": self.request_log,
            "findings": [f.to_dict() for f in self.findings],
        }


class ScanLimits:
    """Configurable scan timeouts (requirement: configurable timeouts)."""

    def __init__(self, connect_timeout: float = 10.0,
                 read_timeout: float = 10.0,
                 total_timeout: float = 60.0):
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self.total_timeout = total_timeout


def _same_origin(base: str, path: str) -> str:
    parts = urlsplit(base)
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def scan_url(url: str, limits: ScanLimits = None,
             allow_private: bool = False, resolver=None) -> ScanReport:
    """Run the full passive scan of one URL. Never raises: failures land in
    the report status/error fields so partial results survive."""
    limits = limits or ScanLimits()
    report = ScanReport(url=url, final_url=url, started_at=time.time())
    request_log: list = []
    cache = {}  # pinned DNS per host

    kwargs = dict(
        allow_private=allow_private,
        resolver=resolver,
        connect_timeout=limits.connect_timeout,
        read_timeout=limits.read_timeout,
        total_timeout=limits.total_timeout,
        resolver_cache=cache,
    )

    try:
        page = safeclient.fetch(url, **kwargs)
    except (FetchError, Exception) as exc:
        report.status = "failed"
        report.error = f"page fetch failed: {exc}"
        report.finished_at = time.time()
        report.request_log = [{"url": url, "error": str(exc)[:300],
                               "ts": time.time()}]
        return report
    request_log.append({"url": url, "status": page.status,
                        "pinned_ip": page.pinned_ip, "ms": page.elapsed_ms})
    report.page_status = page.status
    report.final_url = page.url
    if page.redirect_chain:
        for hop_url, hop_status in page.redirect_chain:
            request_log.append({"url": hop_url, "status": hop_status})
    if page.pinned_ip and page.pinned_ip not in report.pinned_ips:
        report.pinned_ips.append(page.pinned_ip)

    # robots.txt + security.txt off the FINAL origin (validated separately).
    robots = security_txt = None
    for path, fetcher in (("/robots.txt", "robots"),
                          ("/.well-known/security.txt", "security.txt")):
        wurl = _same_origin(page.url, path)
        try:
            res = safeclient.fetch(wurl, **kwargs)
            if fetcher == "robots":
                robots = res
            else:
                security_txt = res
            request_log.append({"url": wurl, "status": res.status,
                                "pinned_ip": res.pinned_ip,
                                "ms": res.elapsed_ms})
            if res.pinned_ip and res.pinned_ip not in report.pinned_ips:
                report.pinned_ips.append(res.pinned_ip)
        except Exception as exc:
            request_log.append({"url": wurl,
                                "error": str(exc)[:300], "ts": time.time()})

    ctx = C.ScanContext(url=page.url, page=page, robots=robots,
                         security_txt=security_txt,
                         factory=FindingFactory(), scan_url=url,
                         request_log=request_log)
    report.findings = C.run_all_checks(ctx)
    report.request_log = request_log
    report.finished_at = time.time()
    report.status = "completed"
    return report
