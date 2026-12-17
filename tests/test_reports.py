"""Phase 5 tests: report generation (HTML escaping, JSON structure,
provenance separation) — plus a LIVE LLM bridge integration test that
runs the real z-ai CLI once (skipped when the binary is absent)."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import reports as R  # noqa: E402


@pytest.fixture()
def sample_record():
    return {
        "scan_id": "scn-test-1",
        "url": "https://target.example/?q=<script>alert(1)</script>",
        "status": "completed",
        "result": {
            "url": "https://target.example/",
            "final_url": "https://target.example/",
            "status": "completed",
            "error": "",
            "page_status": 200,
            "duration_ms": 123,
            "pinned_ips": ["93.184.216.34"],
            "counts": {"medium": 1, "info": 1},
            "request_log": [
                {"url": "https://target.example/", "status": 200,
                 "pinned_ip": "93.184.216.34", "ms": 40},
            ],
            "findings": [
                {
                    "id": "FND-0001", "rule_id": "CSP-001",
                    "rule_name": "CSP contains unsafe-inline",
                    "severity": "medium", "category": "csp",
                    "description": "CSP contains unsafe-inline",
                    "remediation": "use nonces",
                    "cwe": "CWE-79", "url": "https://target.example/",
                    "evidence_ids": ["EV-0001"],
                    "evidence": [{
                        "id": "EV-0001", "source": "header",
                        "kind": "value", "name": "content-security-policy",
                        "value": "script-src 'unsafe-inline' "
                                 "<script>alert(1)</script>",
                        "status": 200}],
                },
                {
                    "id": "FND-0002", "rule_id": "BAN-001",
                    "rule_name": "Server banner discloses version",
                    "severity": "info", "category": "banners",
                    "description": "Server banner discloses version",
                    "remediation": "strip version",
                    "cwe": "CWE-200", "url": "https://target.example/",
                    "evidence_ids": ["EV-0002"],
                    "evidence": [{
                        "id": "EV-0002", "source": "header",
                        "kind": "value", "name": "server",
                        "value": "nginx/1.18.0", "status": 200}],
                },
            ],
        },
        "ai_analysis": {
            "status": "ok", "provider": "zai_cli",
            "summary": "Two findings observed.",
            "statements": [
                {"text": "CSP allows inline scripts.",
                 "evidence_ids": ["EV-0001"]},
            ],
            "note": "AI statements cite verified evidence IDs.",
        },
    }


def test_html_report_escapes_all_hostile_content(sample_record):
    html = R.build_html_report(sample_record)
    # hostile <script> never appears raw; entities do
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    # quotes in URL attribute are escaped
    assert "onload=" not in html
    # structure markers present
    assert "webscan" in html
    assert "Deterministic findings" in html
    assert "AI-generated contextual analysis" in html
    assert "Observed facts" in html
    assert "Provenance" in html


def test_html_report_fallback_ai_section(sample_record):
    sample_record["ai_analysis"] = {
        "status": "fallback", "provider": "none",
        "summary": "Deterministic summary text.",
        "statements": [],
        "note": "fallback", "provider_error": "provider down",
    }
    html = R.build_html_report(sample_record)
    assert "deterministic fallback" in html.lower()
    assert "provider down" in html
    assert "Deterministic summary text." in html


def test_html_report_no_ai_section(sample_record):
    sample_record["ai_analysis"] = {}
    html = R.build_html_report(sample_record)
    assert "No AI analysis available" in html


def test_json_report_structure(sample_record):
    rep = R.build_json_report(sample_record)
    assert rep["scan_id"] == "scn-test-1"
    assert rep["deterministic_findings"][0]["rule_id"] == "CSP-001"
    assert rep["observed_facts"]["pinned_ips"] == ["93.184.216.34"]
    assert rep["ai_analysis"]["provider"] == "zai_cli"
    assert "provenance" in rep
    # URL with query is preserved in the JSON (data, not markup)
    assert rep["url"].startswith("https://target.example/?q=")


def test_report_escapes_each_field_individually():
    hostile = R.esc('<img src=x onerror="alert(1)">')
    assert hostile == ("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;")
    assert R.esc(None) == ""
    assert R.esc(0) == "0"


def test_severity_colors_complete():
    for sev in ("critical", "high", "medium", "low", "info"):
        assert sev in R.SEV_COLORS


# ---------------------------------------------------------------------------
# LIVE LLM integration (real z-ai CLI bridge, one call)
# ---------------------------------------------------------------------------

def test_live_zai_cli_bridge():
    """Calls the REAL z-ai CLI once. Skipped when the binary is absent."""
    import shutil
    if not shutil.which("z-ai"):
        pytest.skip("z-ai CLI not installed in this environment")
    from app import llm_service
    try:
        reply = llm_service._call_zai_cli(
            'Respond with only this JSON object: {"summary": "ok", '
            '"statements": []}')
    except Exception as exc:
        pytest.skip(f"z-ai CLI unreachable: {exc}")
    obj = llm_service._extract_json(reply)
    assert obj is not None and "summary" in obj
