"""reports — escaped HTML and JSON report generation.

All scanned content (URLs, header names/values, evidence, descriptions)
is HTML-escaped before insertion — no exceptions. Reports distinguish:

- Observed facts   (evidence records)
- Deterministic findings (rule registry results)
- AI-generated contextual analysis (clearly labeled, evidence-cited)

The HTML is a self-contained document (inline CSS, no external assets).
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from . import redact


def esc(value) -> str:
    """HTML-escape any value for safe insertion."""
    return html.escape(str(value if value is not None else ""), quote=True)


SEV_COLORS = {
    "critical": "#b3005e", "high": "#c0392b", "medium": "#d68910",
    "low": "#2471a3", "info": "#5d6d7e",
}


def _dt(ts) -> str:
    if not ts:
        return "—"
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%SZ")
    except (TypeError, ValueError):
        return "—"


def build_json_report(rec: dict) -> dict:
    """Full JSON report from a stored scan record."""
    report = rec["result"]
    return {
        "report_version": "1.0",
        "scan_id": rec["scan_id"],
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "url": rec["url"],
        "final_url": report.get("final_url", ""),
        "status": report.get("status"),
        "page_status": report.get("page_status"),
        "duration_ms": report.get("duration_ms"),
        "counts": report.get("counts", {}),
        "observed_facts": {
            "request_log": report.get("request_log", []),
            "pinned_ips": report.get("pinned_ips", []),
        },
        "deterministic_findings": [
            {
                "id": f["id"], "rule_id": f["rule_id"],
                "rule_name": f["rule_name"], "severity": f["severity"],
                "category": f["category"], "description": f["description"],
                "remediation": f["remediation"], "cwe": f["cwe"],
                "url": f["url"], "evidence_ids": f["evidence_ids"],
                "evidence": f.get("evidence", []),
            }
            for f in report.get("findings", [])
        ],
        "ai_analysis": rec.get("ai_analysis") or {},
        "provenance": {
            "deterministic_findings": "computed by fixed rule registry; "
                                      "severity never influenced by AI",
            "ai_analysis": "AI-generated contextual analysis; every "
                           "statement cites verified evidence IDs; "
                           "falls back to deterministic text when the "
                           "LLM is unavailable",
        },
    }


def _section_findings(report: dict) -> str:
    rows = []
    for f in report.get("findings", []):
        color = SEV_COLORS.get(f["severity"], "#5d6d7e")
        ev_rows = []
        for e in f.get("evidence", []):
            ev_rows.append(
                f"<tr><td class='mono'>{esc(e['id'])}</td>"
                f"<td>{esc(e['source'])}</td><td>{esc(e['kind'])}</td>"
                f"<td class='mono'>{esc(e['name'])}</td>"
                f"<td class='mono ev'>{esc(e['value'])}</td>"
                f"<td>{esc(e.get('status') if e.get('status') is not None else '—')}</td>"
                f"</tr>")
        evidence_html = ""
        if ev_rows:
            evidence_html = (
                "<details><summary>Evidence "
                f"({len(ev_rows)})</summary>"
                "<table class='ev'><tr><th>ID</th><th>Source</th>"
                "<th>Kind</th><th>Name</th><th>Value (escaped)</th>"
                "<th>Status</th></tr>"
                + "".join(ev_rows) + "</table></details>")
        rows.append(
            f"<tr><td class='mono'>{esc(f['id'])}</td>"
            f"<td><span class='sev' style='background:{color}'>"
            f"{esc(f['severity'])}</span></td>"
            f"<td class='mono'>{esc(f['rule_id'])}</td>"
            f"<td><b>{esc(f['rule_name'])}</b><br>"
            f"<span class='cat'>{esc(f['category'])}</span><br>"
            f"{esc(f['description'])}"
            f"<br><span class='cwe'>{esc(f['cwe'] or '')}</span>"
            f"{evidence_html}</td>"
            f"<td>{esc(f['remediation'])}</td></tr>")
    if not rows:
        rows = ["<tr><td colspan='5' class='empty'>No findings "
                "recorded.</td></tr>"]
    return "".join(rows)


def _section_ai(ai: dict) -> str:
    if not ai or not ai.get("status") or ai.get("status") == "none":
        return "<p class='ai-none'>No AI analysis available for this scan.</p>"
    status = ai.get("status")
    provider = esc(ai.get("provider", ""))
    if status == "fallback":
        return (
            "<div class='ai fallback'><h3>AI-generated contextual analysis "
            "— NOT AVAILABLE (deterministic fallback)</h3>"
            f"<p class='ai-note'>Provider unavailable or output failed "
            f"validation. This text was generated without AI. "
            f"(provider error: {esc(ai.get('provider_error', ''))})</p>"
            f"<p>{esc(ai.get('summary', ''))}</p>"
            + _ai_statements_html(ai.get("statements", []))
            + "</div>")
    return (
        "<div class='ai ok'><h3>AI-generated contextual analysis</h3>"
        f"<p class='ai-note'>Generated by provider <b>{provider}</b>. "
        "Statements cite verified evidence IDs; severities remain "
        "deterministic.</p>"
        f"<p>{esc(ai.get('summary', ''))}</p>"
        + _ai_statements_html(ai.get("statements", []))
        + "</div>")


def _ai_statements_html(statements: list) -> str:
    if not statements:
        return ""
    items = []
    for st in statements:
        ids = ", ".join(esc(x) for x in st.get("evidence_ids", []))
        items.append(
            f"<li>{esc(st.get('text', ''))} "
            f"<span class='cite'>[evidence: {ids}]</span></li>")
    return "<ol class='ai-statements'>" + "".join(items) + "</ol>"


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>webscan report — {scan_id}</title>
<style>
:root {{ color-scheme: light; }}
body {{ font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
       margin: 0; background: #f4f6f8; color: #1c2833; }}
.wrap {{ max-width: 960px; margin: 0 auto; padding: 24px 16px; }}
h1 {{ font-size: 1.5rem; margin: 0 0 4px; }}
h3 {{ margin: 0 0 8px; font-size: 1.05rem; }}
.meta {{ color: #5d6d7e; font-size: .9rem; margin-bottom: 16px; }}
.card {{ background: #fff; border: 1px solid #d5dbdb; border-radius: 8px;
        padding: 16px; margin-bottom: 16px; overflow-x: auto; }}
table {{ border-collapse: collapse; width: 100%; font-size: .85rem; }}
th, td {{ border: 1px solid #d5dbdb; padding: 6px 8px; text-align: left;
         vertical-align: top; }}
th {{ background: #eaecee; }}
tr:nth-child(even) td {{ background: #fbfbfb; }}
.mono {{ font-family: ui-monospace, "SF Mono", Menlo, monospace;
        font-size: .78rem; }}
.ev {{ max-width: 240px; overflow-wrap: anywhere; }}
.sev {{ color: #fff; padding: 2px 8px; border-radius: 10px;
       font-size: .72rem; text-transform: uppercase; }}
.cat {{ color: #5d6d7e; font-size: .78rem; }}
.cwe {{ color: #7b7d7d; font-size: .75rem; }}
.empty {{ text-align: center; color: #7b7d7d; }}
.ai h3 {{ color: #6c3483; }}
.ai.ok {{ border-color: #a569bd; }}
.ai.fallback {{ border-color: #b7950b; background: #fffdf0; }}
.ai-note {{ font-size: .8rem; color: #7b7d7d; }}
.cite {{ color: #7d3c98; font-size: .75rem;
        font-family: ui-monospace, monospace; }}
ol.ai-statements {{ padding-left: 18px; font-size: .9rem; }}
ol.ai-statements li {{ margin-bottom: 6px; }}
.kv td:first-child {{ width: 180px; color: #5d6d7e; }}
@media (max-width: 640px) {{
  .wrap {{ padding: 12px 8px; }}
  td, th {{ padding: 4px 6px; }}
}}
</style></head><body><div class="wrap">
<h1>webscan — passive scan report</h1>
<p class="meta">Scan <span class="mono">{scan_id}</span> ·
generated {generated} · target
<a href="{url_href}" rel="noopener noreferrer nofollow">{url_text}</a></p>

<div class="card">
<h3>Observed facts</h3>
<table class="kv">
<tr><td>Requested URL</td><td class="mono">{url_text}</td></tr>
<tr><td>Final URL (after validated redirects)</td>
    <td class="mono">{final_url}</td></tr>
<tr><td>Scan status</td><td>{status}</td></tr>
<tr><td>Page status code</td><td>{page_status}</td></tr>
<tr><td>Duration</td><td>{duration} ms</td></tr>
<tr><td>Pinned IPs</td><td class="mono">{pinned}</td></tr>
<tr><td>Requests made</td><td class="mono">{reqs}</td></tr>
</table>
<p class="meta">Request log (observed):</p>
<table><tr><th>URL</th><th>Status</th><th>Pinned IP</th><th>ms</th></tr>
{reqlog}</table>
</div>

<div class="card">
<h3>Deterministic findings ({counts})</h3>
<table>
<tr><th>ID</th><th>Severity</th><th>Rule</th><th>Finding</th>
    <th>Remediation</th></tr>
{findings}
</table>
</div>

<div class="card">
<h3>Provenance</h3>
<p class="meta">Sections above are machine-generated from observed
responses. Severities come from a fixed rule registry and are never
influenced by AI. Evidence values are HTML-escaped excerpts of scanned
content, capped in length.</p>
</div>

{ai_section}

<div class="card">
<h3>Audit</h3>
<p class="meta">This report was generated by webscan v{version}. Audit
history is persisted in SQLite (see <span class="mono">/api/audit</span>).</p>
</div>
</div></body></html>"""


def build_html_report(rec: dict, version: str = "1.0.0") -> str:
    report = rec["result"]
    reqlog_rows = []
    for e in report.get("request_log", []):
        status = e.get("status", e.get("error", "—"))
        reqlog_rows.append(
            f"<tr><td class='mono'>{esc(e.get('url', ''))}</td>"
            f"<td>{esc(status)}</td>"
            f"<td class='mono'>{esc(e.get('pinned_ip', ''))}</td>"
            f"<td>{esc(e.get('ms', '—'))}</td></tr>")
    if not reqlog_rows:
        reqlog_rows = ["<tr><td colspan='4' class='empty'>No requests "
                       "recorded.</td></tr>"]

    counts = report.get("counts", {})
    parts = [f"{counts.get(s, 0)} {s}" for s in
             ("critical", "high", "medium", "low", "info")]
    counts_text = " / ".join(parts)

    ai_section = _section_ai(rec.get("ai_analysis") or {})

    url_text = esc(rec["url"])
    from urllib.parse import quote
    try:
        url_href = esc(quote(rec["url"], safe=":/?#[]@!$&'()*+,;=%"))
    except Exception:
        url_href = "#"

    return _HTML_TEMPLATE.format(
        scan_id=esc(rec["scan_id"]),
        generated=esc(_dt(report.get("finished_at", 0))),
        url_href=url_href,
        url_text=url_text,
        final_url=esc(report.get("final_url", "")),
        status=esc(report.get("status", "")),
        page_status=esc(report.get("page_status", 0)),
        duration=esc(report.get("duration_ms", 0)),
        pinned=esc(", ".join(report.get("pinned_ips", [])) or "—"),
        reqs=len(report.get("request_log", [])),
        reqlog="".join(reqlog_rows),
        counts=esc(counts_text),
        findings=_section_findings(report),
        ai_section=ai_section,
        version=esc(version),
    )
