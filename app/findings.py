"""findings — data model for deterministic scan findings.

Rules
-----
A rule is the deterministic classification: stable ID, title, severity
ladder, CWE mapping, remediation text. AI never defines rules or
severities; it only writes contextual commentary that must cite evidence.

Evidence
--------
Every finding carries evidence fields: header name/value, response status,
body excerpt, TLS metadata. Evidence records get their own IDs (EV-xxxx)
that LLM statements must reference. Evidence content is capped and treated
as untrusted (escaped everywhere, redacted before LLM input).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Evidence:
    id: str
    source: str            # e.g. "header", "body", "tls", "robots.txt"
    kind: str               # e.g. "missing-header", "value", "cert"
    name: str               # header/field name or ""
    value: str = ""         # capped, untrusted
    status: Optional[int] = None

    def to_dict(self):
        return {
            "id": self.id, "source": self.source, "kind": self.kind,
            "name": self.name, "value": self.value, "status": self.status,
        }


@dataclass
class Finding:
    id: str                 # stable: RULE-xx
    rule_id: str            # e.g. "HDR-001"
    rule_name: str
    severity: str           # one of SEVERITIES
    category: str          # e.g. "security-headers"
    description: str        # deterministic text
    evidence_ids: list = field(default_factory=list)
    evidence: list = field(default_factory=list)   # Evidence objects
    remediation: str = ""
    cwe: str = ""
    url: str = ""

    def to_dict(self):
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "evidence_ids": self.evidence_ids,
            "evidence": [e.to_dict() for e in self.evidence],
            "remediation": self.remediation,
            "cwe": self.cwe,
            "url": self.url,
        }


# ---------------------------------------------------------------------------
# The fixed, deterministic rule registry
# ---------------------------------------------------------------------------

RULES = {
    "HDR-001": dict(
        name="Missing Content-Security-Policy",
        category="security-headers",
        severity="medium",
        cwe="CWE-693",
        remediation="Deploy a Content-Security-Policy header on all HTML responses "
                    "(e.g. `default-src 'self'`) and validate it in a staging pass.",
    ),
    "HDR-002": dict(
        name="Missing Strict-Transport-Security",
        category="security-headers",
        severity="medium",
        cwe="CWE-319",
        remediation="Add `Strict-Transport-Security: max-age=63072000; "
                    "includeSubDomains` once TLS is force-enabled.",
    ),
    "HDR-003": dict(
        name="Missing X-Content-Type-Options",
        category="security-headers",
        severity="low",
        cwe="CWE-430",
        remediation="Add `X-Content-Type-Options: nosniff` to all responses.",
    ),
    "HDR-004": dict(
        name="Missing X-Frame-Options",
        category="security-headers",
        severity="low",
        cwe="CWE-1021",
        remediation="Add `X-Frame-Options: DENY` or use CSP frame-ancestors.",
    ),
    "HSTS-001": dict(
        name="HSTS max-age below 6 months",
        category="security-headers",
        severity="low",
        cwe="CWE-319",
        remediation="Raise max-age to at least 15768000 seconds (6 months).",
    ),
    "HSTS-002": dict(
        name="HSTS without includeSubDomains",
        category="security-headers",
        severity="info",
        cwe="CWE-319",
        remediation="Add the includeSubDomains directive if all subdomains are HTTPS.",
    ),
    "CSP-001": dict(
        name="CSP contains unsafe-inline",
        category="csp",
        severity="medium",
        cwe="CWE-79",
        remediation="Remove unsafe-inline; use nonces or hashes for inline scripts/styles.",
    ),
    "CSP-002": dict(
        name="CSP contains unsafe-eval",
        category="csp",
        severity="medium",
        cwe="CWE-79",
        remediation="Remove unsafe-eval; refactor code that uses eval().",
    ),
    "CSP-003": dict(
        name="CSP with wildcard source (*)",
        category="csp",
        severity="low",
        cwe="CWE-79",
        remediation="Replace wildcard sources with explicit allowed origins.",
    ),
    "CSP-004": dict(
        name="CSP missing default-src or script-src",
        category="csp",
        severity="low",
        cwe="CWE-693",
        remediation="Define at least default-src (or script-src) in the policy.",
    ),
    "CKE-001": dict(
        name="Cookie without Secure flag",
        category="cookies",
        severity="high",
        cwe="CWE-614",
        remediation="Set the Secure attribute on every cookie issued over HTTPS.",
    ),
    "CKE-002": dict(
        name="Cookie without HttpOnly flag",
        category="cookies",
        severity="medium",
        cwe="CWE-1004",
        remediation="Set HttpOnly on session cookies not needed by client scripts.",
    ),
    "CKE-003": dict(
        name="Cookie without SameSite",
        category="cookies",
        severity="medium",
        cwe="CWE-352",
        remediation="Set SameSite=Lax or Strict on state-changing cookies.",
    ),
    "TLS-001": dict(
        name="Certificate expires within 30 days",
        category="tls",
        severity="high",
        cwe="CWE-324",
        remediation="Renew the certificate now; expiry within 30 days is urgent.",
    ),
    "TLS-002": dict(
        name="Certificate expires within 90 days",
        category="tls",
        severity="medium",
        cwe="CWE-324",
        remediation="Schedule a renewal before the certificate expires.",
    ),
    "TLS-003": dict(
        name="Certificate already expired",
        category="tls",
        severity="critical",
        cwe="CWE-324",
        remediation="Replace the expired certificate immediately.",
    ),
    "TLS-004": dict(
        name="Hostname not covered by certificate SAN",
        category="tls",
        severity="high",
        cwe="CWE-297",
        remediation="Issue a certificate that covers the scanned hostname (SAN).",
    ),
    "TLS-005": dict(
        name="Weak TLS protocol version (below TLS 1.2)",
        category="tls",
        severity="high",
        cwe="CWE-327",
        remediation="Disable TLS < 1.2 on the server.",
    ),
    "COR-001": dict(
        name="Permissive CORS policy (wildcard with credentials)",
        category="cors",
        severity="high",
        cwe="CWE-942",
        remediation="Never combine Access-Control-Allow-Origin: * with credentials.",
    ),
    "COR-002": dict(
        name="CORS reflects arbitrary origins",
        category="cors",
        severity="medium",
        cwe="CWE-942",
        remediation="Allow-list specific origins instead of reflecting the request Origin.",
    ),
    "COR-003": dict(
        name="CORS wildcard without credentials",
        category="cors",
        severity="info",
        cwe="CWE-942",
        remediation="Prefer an explicit origin allow-list even without credentials.",
    ),
    "MIX-001": dict(
        name="Mixed content on HTTPS page",
        category="mixed-content",
        severity="medium",
        cwe="CWE-311",
        remediation="Load all subresources over HTTPS (or upgrade them via CSP upgrade-insecure-requests).",
    ),
    "SRI-001": dict(
        name="Script tag without SRI integrity attribute",
        category="sri",
        severity="medium",
        cwe="CWE-353",
        remediation="Add integrity and crossorigin attributes to external script tags.",
    ),
    "SRI-002": dict(
        name="Stylesheet link without SRI integrity attribute",
        category="sri",
        severity="low",
        cwe="CWE-353",
        remediation="Add integrity and crossorigin to external stylesheet links.",
    ),
    "BAN-001": dict(
        name="Server banner discloses version",
        category="banners",
        severity="info",
        cwe="CWE-200",
        remediation="Remove version strings from Server/X-Powered-By headers.",
    ),
    "BAN-002": dict(
        name="X-Powered-By header present",
        category="banners",
        severity="info",
        cwe="CWE-200",
        remediation="Strip X-Powered-By from responses.",
    ),
    "ROB-001": dict(
        name="robots.txt missing",
        category="robots",
        severity="info",
        cwe="CWE-200",
        remediation="Publish a robots.txt to control crawler behaviour; ensure no "
                    "private paths are listed (they leak to attackers).",
    ),
    "ROB-002": dict(
        name="robots.txt exposes private paths",
        category="robots",
        severity="low",
        cwe="CWE-541",
        remediation="Remove Disallow entries pointing at admin/private sections; "
                    "protect them with authentication instead.",
    ),
    "SEC-001": dict(
        name="security.txt missing",
        category="securitytxt",
        severity="info",
        cwe="CWE-200",
        remediation="Publish /.well-known/security.txt with a contact method per "
                    "RFC 8615 / RFC 9116.",
    ),
    "SEC-002": dict(
        name="security.txt lacks a Contact field",
        category="securitytxt",
        severity="low",
        cwe="CWE-1056",
        remediation="Add `Contact:` to security.txt (required by RFC 9116).",
    ),
}


def rule_info(rule_id: str) -> dict:
    if rule_id not in RULES:
        raise KeyError(f"unknown rule {rule_id}")
    return RULES[rule_id]


def finding_seq() -> int:
    """Monotonic counter for per-scan finding IDs (FND-0001...)."""
    Finding._seq += 1
    return Finding._seq


Finding._seq = 0


def make_finding(rule_id: str, evidence: list, url: str = "",
                 severity_override: Optional[str] = None,
                 description_extra: str = "") -> Finding:
    """Build a finding from the deterministic rule registry.

    Severity is ALWAYS taken from the registry (deterministic); the
    override is reserved for the TLS expiry ladder which is itself
    deterministic (days-to-expiry buckets) — never from AI input.
    """
    info = rule_info(rule_id)
    f = Finding(
        id=f"FND-{Finding._seq:04d}" if Finding._seq else "FND-0000",
        rule_id=rule_id,
        rule_name=info["name"],
        severity=severity_override or info["severity"],
        category=info["category"],
        description=info["name"] + (
            f". {description_extra}" if description_extra else ""),
        evidence_ids=[e.id for e in evidence],
        evidence=evidence,
        remediation=info["remediation"],
        cwe=info["cwe"],
        url=url,
    )
    return f


def next_finding_id(prefix: str = "FND") -> str:
    Finding._seq += 1
    return f"FND-{Finding._seq:04d}"


def reset_counter():
    Finding._seq = 0
    return Finding._seq


class FindingFactory:
    """Per-scan factory handing out FND-0001..N and EV-0001..N in order."""

    def __init__(self):
        self._f = 0
        self._e = 0

    def finding(self, rule_id: str, evidence: list, url: str = "",
                severity_override: Optional[str] = None,
                description_extra: str = "") -> Finding:
        info = rule_info(rule_id)
        self._f += 1
        return Finding(
            id=f"FND-{self._f:04d}",
            rule_id=rule_id,
            rule_name=info["name"],
            severity=severity_override or info["severity"],
            category=info["category"],
            description=info["name"] + (
                f". {description_extra}" if description_extra else ""),
            evidence_ids=[e.id for e in evidence],
            evidence=evidence,
            remediation=info["remediation"],
            cwe=info["cwe"],
            url=url,
        )

    def evidence(self, source: str, kind: str, name: str, value: str = "",
                 status: Optional[int] = None) -> Evidence:
        self._e += 1
        return Evidence(
            id=f"EV-{self._e:04d}", source=source, kind=kind, name=name,
            value=_cap(value), status=status,
        )


def _cap(value: str, limit: int = 300) -> str:
    """Cap evidence values; untrusted content, never rendered raw."""
    if value is None:
        return ""
    text = str(value)
    if len(text) > limit:
        return text[:limit] + "…"
    return text
