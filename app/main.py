"""main — FastAPI application for the passive web-security scanner.

Endpoints (all functional, no mocks):

- ``POST /api/scan``         submit a scan (async execution) — requires authorization
- ``GET  /api/scan/{id}``    scan status + full report
- ``GET  /api/scans``        scan history list
- ``GET  /api/report/{id}.html`` / ``.json``  escaped reports
- ``GET  /api/audit``        audit tail
- ``GET  /api/health``       liveness + counts
- ``GET  /api/limits``       rate-limit state for the caller
- ``POST /api/authorize/token``      issue a verification token
- ``POST /api/authorize/dns``        verify DNS TXT ownership
- ``POST /api/authorize/well-known`` verify /.well-known file ownership
- ``POST /api/authorize/attest``     record an explicit attestation
- ``GET  /api/authorizations``       list stored authorizations
- ``GET  /api/ai/{scan_id}``         AI analysis (fallback-deterministic)
- ``POST /api/ai/{scan_id}``        (re)generate AI analysis
- ``GET  /``                  single-file UI (no build step)

Rate limiting via token bucket; structured logging; SQLite persistence;
graceful exception handling everywhere.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, Request, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from . import __version__
from . import scanner as scanner_mod
from .authz import Authorizer, issue_token
from .netguard import URLPolicyError, NetGuardError
from .ratelimit import limiter
from .slog import logger
from .storage import Storage

APP_DIR = Path(__file__).resolve().parent
STATIC_UI = APP_DIR / "static" / "index.html"

CONFIG = {
    "db_path": APP_DIR.parent / "webscan.db",
    "fixture_mode": False,       # loopback-only scanning for tests/demo
    "allow_llm": True,           # AI layer enabled (falls back offline)
    "scan_timeouts": dict(connect_timeout=10.0, read_timeout=10.0,
                           total_timeout=60.0),
}

storage = Storage(CONFIG["db_path"])
authorizer = Authorizer(storage)

app = FastAPI(
    title="webscan — passive website security scanner",
    version=__version__,
    description="SSRF-hardened passive scanner with deterministic findings "
                "and optional AI analysis layer.",
)

# --------------------------------------------------------------------------- 
# Models
# ---------------------------------------------------------------------------


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=2048,
                     description="http(s) URL of the authorized target")
    ai_analysis: bool = Field(True, description="also produce AI commentary")
    fixture_mode: bool = Field(False, description="loopback-only target")

    @field_validator("url")
    @classmethod
    def _url_shape(cls, v: str) -> str:
        v = v.strip()
        if not v.lower().startswith(("http://", "https://")):
            raise ValueError("url must start with http:// or https://")
        return v


class TokenRequest(BaseModel):
    url: str


class DnsVerifyRequest(TokenRequest):
    token: str = Field(..., min_length=8, max_length=64)


class WellKnownVerifyRequest(TokenRequest):
    token: str = Field(..., min_length=8, max_length=64)


class AttestationRequest(TokenRequest):
    attestator_name: str = Field(..., min_length=1, max_length=120)
    attestator_email: str = Field(..., min_length=3, max_length=254)
    scope: str = Field("single-scan", max_length=200)
    reason: str = Field("", max_length=500)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _require_authorization(url: str) -> dict:
    existing = authorizer.authorized(url)
    if not existing:
        raise HTTPException(
            status_code=403,
            detail={
                "error": "authorization_required",
                "message": "Verify ownership (DNS TXT / well-known) or post "
                           "an attestation before scanning.",
                "endpoints": ["/api/authorize/token",
                              "/api/authorize/dns",
                              "/api/authorize/well-known",
                              "/api/authorize/attest"],
            },
        )
    return existing


# ---------------------------------------------------------------------------
# Authorization endpoints
# ---------------------------------------------------------------------------

@app.post("/api/authorize/token")
def authorize_token(req: TokenRequest):
    """Issue a one-time verification token for DNS TXT / well-known flows."""
    try:
        token = issue_token()
    except NetGuardError as exc:
        raise HTTPException(400, str(exc))
    host = None
    try:
        host = authorizer and _safe_host(req.url)
    except NetGuardError:
        host = None
    if host is None:
        raise HTTPException(400, "URL rejected by network policy")
    storage.audit("authorization.token_issued", {"host": host})
    dns_name = f"_webscan.{host}"
    return {
        "token": token,
        "host": host,
        "dns_txt_record": {"name": dns_name, "value": f"webscan-verify={token}"},
        "well_known_path": f"/.well-known/webscan-{token}.txt",
        "well_known_content": f"webscan-verify {token}",
        "note": "Place one of these, then POST /api/authorize/dns or "
                "/api/authorize/well-known with the token.",
    }


@app.post("/api/authorize/dns")
def authorize_dns(req: DnsVerifyRequest):
    result = authorizer.verify_and_store(req.url, "dns-txt", req.token)
    return {"granted": result.granted, "method": result.method,
            "reason": result.reason, "detail": result.detail}


@app.post("/api/authorize/well-known")
def authorize_well_known(req: WellKnownVerifyRequest):
    result = authorizer.verify_and_store(req.url, "well-known", req.token)
    return {"granted": result.granted, "method": result.method,
            "reason": result.reason, "detail": result.detail}


@app.post("/api/authorize/attest")
def authorize_attest(req: AttestationRequest):
    result = authorizer.attest_and_store(
        req.url, req.attestator_name, req.attestator_email,
        req.scope, req.reason)
    return {"granted": result.granted, "method": result.method,
            "reason": result.reason, "detail": result.detail}


@app.get("/api/authorizations")
def list_authorizations():
    return {"authorizations": storage.list_authorizations()}


def _safe_host(url: str) -> str:
    from .netguard import validate_url
    return validate_url(url).host


# ---------------------------------------------------------------------------
# Scan endpoints
# ---------------------------------------------------------------------------

_scan_tasks: dict[str, asyncio.Task] = {}


class _Lease:
    """Holds a rate-limit slot until the scan's background work ends."""

    def __init__(self):
        self.active = True

    def release(self):
        if self.active:
            self.active = False
            limiter.release()


def _take_lease_or_429(request: Request):
    """Consume a rate-limit slot; HTTP-429 when the bucket is empty."""
    ip = client_ip(request)
    allowed, retry_after = limiter.allow(ip)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail={"error": "rate_limited",
                    "retry_after_seconds": round(retry_after, 1)},
        )
    return _Lease()


@app.post("/api/scan")
async def post_scan(req: ScanRequest, request: Request):
    """Submit a scan. Authorization required; rate limited."""
    lease = _take_lease_or_429(request)

    fixture_mode = bool(req.fixture_mode or CONFIG["fixture_mode"])

    # Validate URL under network policy FIRST (SSRF guard).
    try:
        from .netguard import validate_url
        validate_url(req.url, allow_private=fixture_mode)
    except URLPolicyError as exc:
        lease.release()
        raise HTTPException(400, f"URL rejected by policy: {exc}")

    # Authorization gate (skip in fixture mode: loopback targets only).
    if fixture_mode:
        if not _is_loopback_url(req.url):
            lease.release()
            raise HTTPException(400, "fixture_mode allows loopback targets only")
        storage.audit("scan.fixture_mode", {"url": req.url})
    else:
        try:
            auth = _require_authorization(req.url)
        except HTTPException:
            lease.release()
            raise
        storage.audit("scan.authorized_start", {
            "url": req.url, "method": auth["method"]})

    scan_id = f"scn-{int(time.time()*1000)}-{secrets.token_hex(4)}"
    storage.create_scan(scan_id, req.url, {
        "ai_analysis": req.ai_analysis, "fixture_mode": fixture_mode,
    })
    logger.info("scan.submitted", scan_id=scan_id, url=req.url)

    async def run_scan():
        try:
            loop = asyncio.get_running_loop()
            report = await loop.run_in_executor(
                None, lambda: scanner_mod.scan_url(
                    req.url,
                    limits=scanner_mod.ScanLimits(**CONFIG["scan_timeouts"]),
                    allow_private=fixture_mode,
                ))
            storage.update_scan(scan_id, report.to_dict())
            storage.save_findings(scan_id, report.to_dict()["findings"])
            logger.info("scan.completed", scan_id=scan_id,
                        status=report.status,
                        findings=len(report.findings))
            if req.ai_analysis and CONFIG["allow_llm"]:
                from . import llm_service
                # Mark the row so pollers know the AI step is still running.
                storage.execute(
                    "UPDATE scans SET status='analyzing' WHERE scan_id=? "
                    "AND status='completed'", (scan_id,))
                ai = await llm_service.analyze_scan(scan_id)
                storage.execute(
                    "UPDATE scans SET status='completed' WHERE scan_id=?",
                    (scan_id,))
                logger.info("scan.ai_done", scan_id=scan_id,
                            ai_status=ai.get("status"))
        except Exception as exc:  # graceful failure, stored in the report
            logger.error("scan.failed", scan_id=scan_id, error=str(exc)[:200])
            storage.update_scan(scan_id, {
                "url": req.url, "final_url": req.url, "status": "failed",
                "error": f"internal: {exc}", "finished_at": time.time(),
                "duration_ms": 0, "page_status": 0,
                "counts": {}, "findings": [], "request_log": [],
            })
        finally:
            lease.release()

    _scan_tasks[scan_id] = asyncio.create_task(run_scan())
    return {"scan_id": scan_id, "status": "submitted",
            "poll": f"/api/scan/{scan_id}"}


def _is_loopback_url(url: str) -> bool:
    from .netguard import validate_url
    try:
        t = validate_url(url, allow_private=True)
    except URLPolicyError:
        return False
    if t.is_ip_literal and t.host.startswith("127."):
        return True
    # localhost name resolves to loopback
    import socket as _s
    try:
        infos = _s.getaddrinfo(t.host, None)
    except OSError:
        return False
    return all(sa[4][0].startswith("127.") or sa[4][0] == "::1"
               for sa in infos) and bool(infos)


@app.get("/api/scan/{scan_id}")
def get_scan(scan_id: str):
    rec = storage.get_scan(scan_id)
    if not rec:
        raise HTTPException(404, f"scan {scan_id} not found")
    if rec["status"] in ("pending", "analyzing"):
        return {"scan_id": scan_id, "status": rec["status"],
                "note": "scan running" if rec["status"] == "pending"
                else "AI analysis running"}
    report = rec["result"]
    return {"scan_id": scan_id, **report,
            "ai_analysis": rec["ai_analysis"]}


@app.get("/api/scans")
def list_scans(limit: int = Query(50, ge=1, le=200),
               offset: int = Query(0, ge=0)):
    return {"scans": storage.list_scans(limit, offset),
            "total": storage.scan_count()}


@app.get("/api/audit")
def audit(limit: int = Query(100, ge=1, le=500)):
    return {"audit": storage.audit_tail(limit)}


@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__,
            "scans": storage.scan_count(),
            "ai": {"enabled": CONFIG["allow_llm"],
                   "available": _ai_available()}}


def _ai_available() -> bool:
    try:
        from . import llm_service
        return llm_service.available()
    except Exception:
        return False


@app.get("/api/limits")
def limits(request: Request):
    ip = client_ip(request)
    bucket = limiter._bucket(ip)
    bucket._refill()
    return {"capacity": limiter.capacity,
            "tokens": round(bucket.tokens, 2),
            "refill_per_second": round(limiter.refill_per_second, 4),
            "max_concurrent": limiter.max_concurrent}


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

@app.get("/api/report/{scan_id}.json")
def report_json(scan_id: str):
    rec = storage.get_scan(scan_id)
    if not rec:
        raise HTTPException(404, "scan not found")
    from . import reports as R
    return JSONResponse(R.build_json_report(rec))


@app.get("/api/report/{scan_id}.html", response_class=HTMLResponse)
def report_html(scan_id: str):
    rec = storage.get_scan(scan_id)
    if not rec:
        raise HTTPException(404, "scan not found")
    from . import reports as R
    html = R.build_html_report(rec)
    storage.audit("report.generated", {"scan_id": scan_id, "format": "html"})
    return HTMLResponse(html)


# ---------------------------------------------------------------------------
# AI analysis endpoint
# ---------------------------------------------------------------------------

@app.get("/api/ai/{scan_id}")
async def get_ai(scan_id: str):
    rec = storage.get_scan(scan_id)
    if not rec:
        raise HTTPException(404, "scan not found")
    if not rec["ai_analysis"]:
        return {"status": "none"}
    return rec["ai_analysis"]


@app.post("/api/ai/{scan_id}")
async def post_ai(scan_id: str):
    rec = storage.get_scan(scan_id)
    if not rec:
        raise HTTPException(404, "scan not found")
    if rec["status"] == "pending":
        raise HTTPException(409, "scan still running")
    from . import llm_service
    ai = await llm_service.analyze_scan(scan_id)
    return ai


# ---------------------------------------------------------------------------
# UI
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def index():
    if STATIC_UI.exists():
        return HTMLResponse(STATIC_UI.read_text())
    return HTMLResponse("<h1>webscan</h1><p>UI file missing</p>")


@app.exception_handler(HTTPException)
async def http_exc_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": "http_error", "status": exc.status_code,
                 "detail": exc.detail},
    )


@app.exception_handler(Exception)
async def unhandled_exc_handler(request: Request, exc: Exception):
    logger.error("app.unhandled_exception", path=request.url.path,
                 error=str(exc)[:300])
    return JSONResponse(
        status_code=500,
        content={"error": "internal_error",
                 "message": "The request failed; see server logs."},
    )
