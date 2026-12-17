"""redact — secret redaction for logs and LLM input.

Two layers:

1. Pattern-based scrubbing of common secret formats (Bearer tokens, API
   keys, session ids, AWS keys, JWTs) from any text before it is logged
   or sent to the LLM.
2. An allowlist projection for LLM input: only the listed fields from
   findings/evidence ever leave the deterministic layer, and values are
   truncated and scrubbed.
"""

from __future__ import annotations

import re


PATTERNS = [
    (re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.I),
     "Bearer [REDACTED]"),
    # key=value secret pairs (key captured, value redacted)
    (re.compile(r"(?i)\b(api[-_]?key|apikey|token|secret|password|passwd|"
                r"passphrase|auth[-_]?key|access[-_]?key|private[-_]?key|"
                r"credential|sessionid|sid|jsessionid|phpsessid|csrf|"
                r"xsrf)\b(\s*[\"']?\s*[:=]\s*)([A-Za-z0-9\-_.~+/!]{6,})"),
     r"\1\2[REDACTED]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"sk-[A-Za-z0-9\-_]{20,}"), "[REDACTED-API-KEY]"),
    (re.compile(r"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*"),
     "[REDACTED-JWT]"),
    (re.compile(r"(?i)authorization:\s*\S+"), "authorization: [REDACTED]"),
    (re.compile(r"(?i)cookie:\s*\S+"), "cookie: [REDACTED]"),
]


def scrub(text: str) -> str:
    """Redact secret-looking substrings from arbitrary text."""
    if not text:
        return text
    out = text
    for pattern, repl in PATTERNS:
        out = pattern.sub(repl, out)
    return out


# Fields allowed into LLM input (allowlist only; everything else dropped).
EVIDENCE_ALLOWLIST = ("id", "source", "kind", "name", "status")
FINDING_ALLOWLIST = ("id", "rule_id", "rule_name", "severity", "category",
                    "description", "evidence_ids", "cwe", "url")
VALUE_MAX_CHARS = 160


def evidence_for_llm(evidence: dict) -> dict:
    """Project an evidence record to the LLM-safe allowlist.

    Crucially drops ``value`` — raw response content — and keeps only
    structural metadata. What the LLM sees describes the finding; it does
    not carry page content, cookie values, or header payloads.
    """
    out = {k: evidence[k] for k in EVIDENCE_ALLOWLIST if k in evidence}
    return out


def finding_for_llm(finding: dict) -> dict:
    """Project a finding for LLM input; scrub all free-text fields."""
    out = {k: finding[k] for k in FINDING_ALLOWLIST if k in finding}
    for k in ("rule_name", "description"):
        if k in out:
            out[k] = scrub(str(out[k]))[:VALUE_MAX_CHARS]
    if "url" in out:
        out["url"] = scrub(str(out["url"]))
    return out


def findings_for_llm(findings: list) -> list:
    return [finding_for_llm(f) for f in findings]


def scrub_deep(obj):
    """Recursively scrub all string values in a nested structure."""
    if isinstance(obj, dict):
        return {k: scrub_deep(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub_deep(v) for v in obj]
    if isinstance(obj, str):
        return scrub(obj)
    return obj
