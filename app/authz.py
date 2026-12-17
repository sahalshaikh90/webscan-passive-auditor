"""authz — target ownership verification before any scan runs.

A scan requires ONE of:

1. **DNS TXT proof**: a TXT record ``webscan-verify=<token>`` on the exact
   host (or ``_webscan.<host>``) matching the one-time token issued by
   this tool. Verified live via dnspython with a short timeout.
2. **Well-known file proof**: ``/.well-known/webscan-<token>.txt`` on the
   target returning exactly ``webscan-verify <token>`` (fetched through
   the SSRF-guarded safeclient).
3. **Explicit authorization attestation**: the operator POSTs an
   attestation (name, email, scope, reason) which is stored in the audit
   log with full detail. No verification call is made; the record itself
   is the authorization, clearly labeled as attestation-based.

Every grant, denial, and verification attempt is audit-logged.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Optional

from . import safeclient
from .netguard import URLPolicyError, validate_url


@dataclass
class AuthorizationResult:
    granted: bool
    method: str          # dns-txt | well-known | attestation | none
    detail: dict
    reason: str = ""


TXT_PREFIX = "webscan-verify="


def issue_token() -> str:
    """One-time verification token for DNS TXT / well-known flows."""
    return secrets.token_hex(16)


def _host_of(url: str) -> str:
    t = validate_url(url)
    return t.host


def verify_dns_txt(url: str, token: str, timeout: float = 5.0) -> AuthorizationResult:
    """Check TXT ``webscan-verify=<token>`` at ``_webscan.<host>`` or host."""
    import dns.resolver
    import dns.exception
    host = _host_of(url)
    names = [f"_webscan.{host}", host]
    for name in names:
        try:
            answers = dns.resolver.resolve(name, "TXT", lifetime=timeout)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                dns.exception.Timeout, dns.resolver.NoNameservers,
                Exception):
            continue
        for rdata in answers:
            for txt in getattr(rdata, "strings", []):
                text = txt.decode() if isinstance(txt, bytes) else str(txt)
                if text.strip() == f"{TXT_PREFIX}{token}":
                    return AuthorizationResult(
                        granted=True, method="dns-txt",
                        detail={"name": name, "matched": text},
                        reason="DNS TXT verification matched",
                    )
    return AuthorizationResult(
        granted=False, method="dns-txt",
        detail={"names": names, "token": _mask(token)},
        reason="No matching webscan-verify TXT record",
    )


def verify_well_known(url: str, token: str) -> AuthorizationResult:
    """Fetch ``/.well-known/webscan-<token>.txt`` and match content."""
    host_url = url.rstrip("/") + "/"
    wk_url = f"{host_url}.well-known/webscan-{token}.txt"
    try:
        result = safeclient.fetch(wk_url)
    except Exception as exc:
        return AuthorizationResult(
            granted=False, method="well-known",
            detail={"url": wk_url, "error": str(exc)[:200]},
            reason="well-known fetch failed",
        )
    expected = f"webscan-verify {token}"
    if result.status == 200 and result.text().strip() == expected:
        return AuthorizationResult(
            granted=True, method="well-known",
            detail={"url": wk_url},
            reason="well-known file content matched",
        )
    return AuthorizationResult(
        granted=False, method="well-known",
        detail={"url": wk_url, "status": result.status},
        reason="well-known file missing or mismatched",
    )


def make_attestation(url: str, attestator_name: str, attestator_email: str,
                     scope: str, reason: str) -> AuthorizationResult:
    """Explicit operator attestation (no external verification)."""
    if not (attestator_name or "").strip() or not (attestator_email or "").strip():
        return AuthorizationResult(
            granted=False, method="attestation",
            detail={},
            reason="attestation requires a name and email",
        )
    host = _host_of(url)
    return AuthorizationResult(
        granted=True, method="attestation",
        detail={
            "attestator": attestator_name,
            "email": attestator_email,
            "scope": scope or "single-scan",
            "reason": reason or "operator attestation",
            "attested_at": time.time(),
            "host": host,
        },
        reason="explicit authorization attestation recorded",
    )


def _mask(token: str) -> str:
    return token[:4] + "…" + token[-2:] if len(token) > 8 else "…"


class Authorizer:
    """Coordinates verification + storage + audit of authorizations."""

    def __init__(self, storage):
        self.storage = storage

    def authorized(self, url: str) -> Optional[dict]:
        """Existing non-expired authorization for the URL's host, or None."""
        try:
            host = _host_of(url)
        except URLPolicyError:
            return None
        return self.storage.get_authorization(host)

    def grant(self, url: str, method: str, detail: dict,
              expires_at: float = 0.0) -> None:
        host = _host_of(url)
        self.storage.save_authorization(host, method, detail, expires_at)
        self.storage.audit("authorization.granted", {
            "host": host, "method": method, "detail": detail,
        })

    def deny(self, url: str, method: str, reason: str) -> None:
        try:
            host = _host_of(url)
        except URLPolicyError:
            host = "invalid-url"
        self.storage.audit("authorization.denied", {
            "host": host, "method": method, "reason": reason,
        })

    def verify_and_store(self, url: str, method: str, token: str) -> AuthorizationResult:
        """Run the chosen verification and persist on success."""
        if method == "dns-txt":
            result = verify_dns_txt(url, token)
        elif method == "well-known":
            result = verify_well_known(url, token)
        else:
            return AuthorizationResult(
                granted=False, method=method, detail={},
                reason=f"unknown method {method}")
        if result.granted:
            self.grant(url, "dns-txt" if method == "dns-txt" else "well-known",
                       result.detail)
        else:
            self.deny(url, method, result.reason)
        return result

    def attest_and_store(self, url: str, name: str, email: str,
                         scope: str, reason: str) -> AuthorizationResult:
        result = make_attestation(url, name, email, scope, reason)
        if result.granted:
            self.grant(url, "attestation", result.detail)
        else:
            self.deny(url, "attestation", result.reason)
        return result
