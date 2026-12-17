"""Phase 2 tests: scanner + checks against the offline fixtures.

All fixture-mode tests run offline (loopback only, no API key, no
external network). Verifies the deterministic finding set.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import scanner, safeclient  # noqa: E402
from app.fixtures import FixtureServer  # noqa: E402


@pytest.fixture(scope="module")
def fixture_site():
    with FixtureServer() as fs:
        yield fs


@pytest.fixture(scope="module")
def insecure_report(fixture_site):
    return scanner.scan_url(fixture_site.url, allow_private=True)


@pytest.fixture(scope="module")
def clean_report(fixture_site):
    return scanner.scan_url(f"{fixture_site.url}clean", allow_private=True)


def test_scan_completes(insecure_report):
    assert insecure_report.status == "completed"
    assert insecure_report.page_status == 200
    assert insecure_report.error == ""


def test_finding_ids_stable(insecure_report):
    ids = [f.id for f in insecure_report.findings]
    assert ids == [f"FND-{i:04d}" for i in range(1, len(ids) + 1)]
    for f in insecure_report.findings:
        assert f.evidence_ids, f"finding {f.id} lacks evidence"


# --- expected deterministic findings on the insecure page --------------

def test_missing_xcto(insecure_report):
    # fixture sets X-Content-Type-Options on the insecure page, so no HDR-003
    assert "HDR-003" not in [f.rule_id for f in insecure_report.findings]


def test_missing_xfo_and_hsts(insecure_report):
    rules = {f.rule_id for f in insecure_report.findings}
    assert "HDR-004" in rules          # no X-Frame-Options, no frame-ancestors
    # http page -> HSTS check skipped entirely (HSTS is https-only)
    assert "HDR-002" not in rules
    assert "HSTS-001" not in rules


def test_csp_findings(insecure_report):
    rules = {f.rule_id for f in insecure_report.findings}
    assert "CSP-001" in rules          # unsafe-inline
    assert "CSP-002" in rules          # unsafe-eval
    assert "CSP-003" in rules          # wildcard source
    assert "CSP-004" not in rules      # default-src present


def test_cookie_flags(insecure_report):
    rules = [f.rule_id for f in insecure_report.findings]
    # http page: Secure flag only applies on https; HttpOnly/SameSite missing
    assert "CKE-002" in rules
    assert "CKE-003" in rules
    assert "CKE-001" not in rules      # plain http page -> no CKE-001


def test_banners(insecure_report):
    rules = {f.rule_id for f in insecure_report.findings}
    assert "BAN-001" in rules          # Server: nginx/1.18.0
    assert "BAN-002" in rules          # X-Powered-By


def test_cors(insecure_report):
    rules = {f.rule_id for f in insecure_report.findings}
    assert "COR-001" in rules          # ACAO * with credentials


def test_mixed_content_on_http_not_flagged(insecure_report):
    """Mixed content only applies to https pages."""
    assert "MIX-001" not in {f.rule_id for f in insecure_report.findings}


def test_sri_missing_scripts(insecure_report):
    rules = {f.rule_id for f in insecure_report.findings}
    assert "SRI-001" in rules          # external script without integrity
    assert "SRI-002" in rules          # external stylesheet without integrity


def test_robots_private_paths(insecure_report):
    rules = {f.rule_id for f in insecure_report.findings}
    assert "ROB-002" in rules


def test_security_txt_missing_contact(insecure_report):
    rules = {f.rule_id for f in insecure_report.findings}
    assert "SEC-002" in rules


# --- clean page: few findings -------------------------------------------

def test_clean_page_minimal(clean_report):
    rules = [f.rule_id for f in clean_report.findings]
    # clean page sets all headers and safe cookies; on plain http:
    # - HSTS missing (HDR-002) fires because page is http? No: check skips
    #   HSTS on non-https. So expect: header inventory only + robots txt
    #   from /clean-robots.txt? scan fetches /robots.txt (insecure one).
    assert "HDR-001" not in rules
    assert "HDR-003" not in rules
    assert "HDR-004" not in rules
    assert "CSP-001" not in rules and "CSP-002" not in rules
    assert "CKE-002" not in rules and "CKE-003" not in rules


def test_request_log_captured(insecure_report):
    log = insecure_report.request_log
    assert any(entry.get("status") == 200 for entry in log)
    assert any("robots.txt" in e.get("url", "") for e in log)
    assert any("security.txt" in e.get("url", "") for e in log)


def test_counts_shape(insecure_report):
    c = insecure_report.counts()
    assert set(c.keys()) == {"info", "low", "medium", "high", "critical"}
    assert sum(c.values()) == len(insecure_report.findings)


def test_scan_failure_reported():
    rep = scanner.scan_url("http://127.0.0.1:9/nope", allow_private=True)
    assert rep.status == "failed"
    assert "page fetch failed" in rep.error


def test_determinism_of_findings(fixture_site):
    r1 = scanner.scan_url(fixture_site.url, allow_private=True)
    r2 = scanner.scan_url(fixture_site.url, allow_private=True)
    sig1 = [(f.rule_id, f.severity) for f in r1.findings]
    sig2 = [(f.rule_id, f.severity) for f in r2.findings]
    assert sig1 == sig2


def test_evidence_capped():
    from app.findings import FindingFactory
    f = FindingFactory()
    ev = f.evidence("body", "x", "n", "A" * 5000)
    assert len(ev.value) <= 301


def test_rule_registry_severities():
    from app import findings as F
    for rid, info in F.RULES.items():
        assert info["severity"] in F.SEVERITIES, rid
        assert info["name"] and info["remediation"], rid
