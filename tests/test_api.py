"""Phase 3 tests: API end-to-end, authorization, rate limiting, storage,
schema validation — via FastAPI TestClient against the fixture server.

All tests run offline: loopback fixture targets only, AI layer disabled
by default (explicitly exercised in test_llm.py).
"""

import json
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.fixtures import FixtureServer  # noqa: E402
from app import ratelimit  # noqa: E402


@pytest.fixture(scope="module")
def fixture_site():
    with FixtureServer() as fs:
        yield fs


@pytest.fixture()
def client(tmp_path):
    """A fresh app+db per test (clean rate limits and authorization)."""
    from app import main as appmod
    appmod.CONFIG["db_path"] = tmp_path / "test.db"
    appmod.storage.close()
    appmod.storage = appmod.Storage(appmod.CONFIG["db_path"])
    appmod.authorizer = appmod.Authorizer(appmod.storage)
    ratelimit.reset_limiter()
    # default limiter imported into main under that name at import time
    appmod.limiter = ratelimit.limiter
    with TestClient(appmod.app) as tc:
        yield tc


# ---------------------------------------------------------------------------
# health / UI
# ---------------------------------------------------------------------------

def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert "scans" in body and "ai" in body


def test_ui_served(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "webscan" in r.text
    assert "<script>" in r.text  # single-file UI with inline JS


# ---------------------------------------------------------------------------
# schema validation
# ---------------------------------------------------------------------------

def test_scan_requires_valid_json_schema(client):
    r = client.post("/api/scan", json={"url": "not-a-url"})
    assert r.status_code == 422  # pydantic validation
    r = client.post("/api/scan", json={})
    assert r.status_code == 422
    r = client.post("/api/scan", content=b"garbage",
                    headers={"Content-Type": "application/json"})
    assert r.status_code == 422


def test_scan_url_policy_rejected(client):
    """Schema-valid URL that violates network policy is rejected 400."""
    for bad in ("http://127.0.0.1:8080/x", "http://169.254.169.254/",
                "http://admin@127.0.0.1/", "ftp://example.com/"):
        r = client.post("/api/scan", json={"url": bad})
        assert r.status_code in (400, 422), (bad, r.status_code)


# ---------------------------------------------------------------------------
# authorization gate
# ---------------------------------------------------------------------------

def test_scan_requires_authorization(client, fixture_site):
    url = "https://public-target.example/"
    r = client.post("/api/scan", json={"url": url})
    assert r.status_code == 403
    detail = r.json()["detail"]
    assert detail["error"] == "authorization_required"
    assert "authorize" in str(detail).lower()


def test_scan_authorized_after_attestation(client, fixture_site):
    url = "https://authorized-target.example/"
    r = client.post("/api/authorize/attest", json={
        "url": url,
        "attestator_name": "Ops Engineer",
        "attestator_email": "ops@example.com",
        "scope": "single-scan",
        "reason": "quarterly review",
    })
    assert r.status_code == 200 and r.json()["granted"] is True
    # the host now scans (DNS will fail for .example, but the gate passed:
    # the scan runs and records the failure in the report, not a 403)
    r2 = client.post("/api/scan", json={"url": url})
    assert r2.status_code == 200
    scan_id = r2.json()["scan_id"]
    # wait for async scan completion
    for _ in range(50):
        rec = client.get(f"/api/scan/{scan_id}").json()
        if rec.get("status") not in ("pending", None):
            break
        time.sleep(0.1)
    assert rec["status"] == "failed"  # .example does not resolve
    assert "DNS" in rec["error"] or "page fetch failed" in rec["error"]


def test_attestation_requires_name_and_email(client):
    # schema-level: pydantic rejects empty name/email outright (422)
    r = client.post("/api/authorize/attest", json={
        "url": "https://x.example/",
        "attestator_name": "",
        "attestator_email": "",
    })
    assert r.status_code == 422
    # app-level: whitespace-only name passes schema but fails validation
    r2 = client.post("/api/authorize/attest", json={
        "url": "https://x.example/",
        "attestator_name": "   ",
        "attestator_email": "ops@example.com",
    })
    assert r2.status_code == 200
    assert r2.json()["granted"] is False


def test_token_issuance_and_wellknown_verification(client):
    url = "https://wellknown-target.example/"
    r = client.post("/api/authorize/token", json={"url": url})
    assert r.status_code == 200
    body = r.json()
    token = body["token"]
    assert len(token) >= 16
    assert body["dns_txt_record"]["name"] == "_webscan.wellknown-target.example"
    # verification with a wrong token fails (fetch will fail for .example)
    r2 = client.post("/api/authorize/well-known", json={
        "url": url, "token": "0" * 32})
    assert r2.status_code == 200 and r2.json()["granted"] is False


# ---------------------------------------------------------------------------
# fixture-mode scans end-to-end
# ---------------------------------------------------------------------------

def test_fixture_scan_end_to_end(client, fixture_site):
    r = client.post("/api/scan", json={
        "url": fixture_site.url, "fixture_mode": True,
        "ai_analysis": False})
    assert r.status_code == 200
    scan_id = r.json()["scan_id"]
    for _ in range(100):
        rec = client.get(f"/api/scan/{scan_id}").json()
        if rec.get("status") not in ("pending", None):
            break
        time.sleep(0.1)
    assert rec["status"] == "completed"
    assert rec["page_status"] == 200
    rules = {f["rule_id"] for f in rec["findings"]}
    assert "CSP-001" in rules
    assert "COR-001" in rules
    assert "CKE-002" in rules
    assert "ROB-002" in rules
    assert rec["counts"]["medium"] >= 3


def test_fixture_scan_non_loopback_rejected(client):
    """fixture_mode must not allow non-loopback targets."""
    r = client.post("/api/scan", json={
        "url": "https://example.com/", "fixture_mode": True})
    assert r.status_code == 400


def test_scan_history_and_get(client, fixture_site):
    r = client.post("/api/scan", json={
        "url": fixture_site.url + "clean", "fixture_mode": True,
        "ai_analysis": False})
    scan_id = r.json()["scan_id"]
    for _ in range(100):
        rec = client.get(f"/api/scan/{scan_id}").json()
        if rec.get("status") not in ("pending", None):
            break
        time.sleep(0.1)
    hist = client.get("/api/scans").json()
    assert hist["total"] >= 1
    assert any(s["scan_id"] == scan_id for s in hist["scans"])
    got = client.get(f"/api/scan/{scan_id}").json()
    assert got["scan_id"] == scan_id


def test_scan_404(client):
    r = client.get("/api/scan/does-not-exist")
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# rate limiting
# ---------------------------------------------------------------------------

def test_rate_limit_kicks_in(client, fixture_site):
    ratelimit.reset_limiter()
    from app import main as appmod
    appmod.limiter = ratelimit.limiter
    codes = []
    scan_ids = []
    for i in range(8):
        r = client.post("/api/scan", json={
            "url": fixture_site.url, "fixture_mode": True,
            "ai_analysis": False})
        codes.append(r.status_code)
        if r.status_code == 200:
            scan_ids.append(r.json()["scan_id"])
            # let each scan finish so the concurrency cap is not the limiter
            for _ in range(100):
                rec = client.get(f"/api/scan/{scan_ids[-1]}").json()
                if rec.get("status") not in ("pending", None):
                    break
                time.sleep(0.05)
    # capacity 5 => exactly 5 allowed submissions, then 429
    allowed = [c for c in codes if c == 200]
    assert len(allowed) == 5, codes
    assert codes.count(429) == 3, codes
    # the 429 carries a retry hint
    r = client.post("/api/scan", json={
        "url": fixture_site.url, "fixture_mode": True})
    assert r.status_code == 429
    assert "retry_after_seconds" in r.json()["detail"]


def test_rate_limit_headers_and_limits(client):
    r = client.get("/api/limits")
    assert r.status_code == 200
    body = r.json()
    assert body["capacity"] == 5
    assert "tokens" in body


# ---------------------------------------------------------------------------
# audit trail
# ---------------------------------------------------------------------------

def test_audit_records_events(client, fixture_site):
    r = client.post("/api/scan", json={
        "url": fixture_site.url, "fixture_mode": True, "ai_analysis": False})
    assert r.status_code == 200
    time.sleep(0.8)
    audit = client.get("/api/audit").json()["audit"]
    events = [a["event"] for a in audit]
    assert "scan.fixture_mode" in events
    assert any(e.startswith("scan.") for e in events)


def test_audit_records_authorization(client):
    client.post("/api/authorize/attest", json={
        "url": "https://audit-target.example/",
        "attestator_name": "Auditor",
        "attestator_email": "audit@example.com",
    })
    audit = client.get("/api/audit").json()["audit"]
    events = [a["event"] for a in audit]
    assert "authorization.granted" in events


# ---------------------------------------------------------------------------
# reports
# ---------------------------------------------------------------------------

def test_html_report_escaped(client, fixture_site):
    """Hostile scanned content must appear HTML-escaped in the report."""
    r = client.post("/api/scan", json={
        "url": fixture_site.url + "xss", "fixture_mode": True,
        "ai_analysis": False})
    scan_id = r.json()["scan_id"]
    for _ in range(100):
        rec = client.get(f"/api/scan/{scan_id}").json()
        if rec.get("status") not in ("pending", None):
            break
        time.sleep(0.1)
    assert rec["status"] == "completed"
    # the scan itself saw the hostile cookie
    assert any("<script>" in f for f in
               [json.dumps(f) for f in rec["findings"]])
    html = client.get(f"/api/report/{scan_id}.html").text
    assert "webscan" in html
    assert "Deterministic findings" in html
    # raw hostile tag must NOT appear; escaped entity must
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_json_report_structure(client, fixture_site):
    r = client.post("/api/scan", json={
        "url": fixture_site.url, "fixture_mode": True, "ai_analysis": False})
    scan_id = r.json()["scan_id"]
    for _ in range(100):
        rec = client.get(f"/api/scan/{scan_id}").json()
        if rec.get("status") not in ("pending", None):
            break
        time.sleep(0.1)
    rep = client.get(f"/api/report/{scan_id}.json").json()
    assert rep["scan_id"] == scan_id
    assert "deterministic_findings" in rep
    assert "observed_facts" in rep
    assert "provenance" in rep
    assert isinstance(rep["deterministic_findings"], list)
    assert len(rep["deterministic_findings"]) >= 10


def test_report_404(client):
    assert client.get("/api/report/none.html").status_code == 404
    assert client.get("/api/report/none.json").status_code == 404


# ---------------------------------------------------------------------------
# storage
# ---------------------------------------------------------------------------

def test_storage_roundtrip(tmp_path):
    from app.storage import Storage
    s = Storage(tmp_path / "s.db")
    s.create_scan("scn-1", "https://x.example/", {})
    s.update_scan("scn-1", {
        "url": "https://x.example/", "final_url": "https://x.example/",
        "status": "completed", "error": "", "finished_at": 1.0,
        "duration_ms": 5, "page_status": 200, "counts": {},
        "findings": [], "request_log": [],
    })
    s.save_findings("scn-1", [{
        "id": "FND-0001", "rule_id": "HDR-001", "rule_name": "Missing CSP",
        "severity": "medium", "category": "security-headers",
        "description": "d", "remediation": "r", "cwe": "CWE-693",
        "url": "https://x.example/", "evidence_ids": ["EV-0001"],
        "evidence": [{"id": "EV-0001", "source": "header",
                      "kind": "missing-header", "name": "csp",
                      "value": "x", "status": 200}],
    }])
    rec = s.get_scan("scn-1")
    assert rec["status"] == "completed"
    assert rec["result"]["page_status"] == 200
    fs = s.findings_for_scan("scn-1")
    assert fs[0]["finding_id"] == "FND-0001"
    assert fs[0]["evidence"][0]["evidence_id"] == "EV-0001"
    s.audit("test.event", {"k": 1})
    assert s.audit_tail(10)[0]["event"] == "test.event"
    s.close()


def test_authorization_storage_expiry(tmp_path):
    from app.storage import Storage
    s = Storage(tmp_path / "s.db")
    s.save_authorization("h.example", "attestation", {"n": 1},
                         expires_at=time.time() - 10)
    assert s.get_authorization("h.example") is None  # expired
    s.save_authorization("h.example", "attestation", {"n": 2})
    got = s.get_authorization("h.example")
    assert got["method"] == "attestation"
    s.close()
