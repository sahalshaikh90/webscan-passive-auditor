"""webscan — a passive, SSRF-hardened website security scanner.

Subpackages:

- ``netguard`` — URL/IP/DNS validation and pinned-socket connections.
- ``safeclient`` — manual HTTP(S) fetches with redirect re-validation.
- ``checks`` — the fixed passive check set with deterministic severities.
- ``storage`` — SQLite persistence for scans, findings, evidence, audit.
- ``authz`` — target ownership verification (DNS TXT / well-known / attestation).
- ``llm`` — optional AI analysis layer with citation enforcement.
- ``reports`` — escaped HTML/JSON report rendering.
- ``ratelimit`` — token-bucket rate limiting.
- ``redact`` — secret redaction for logs and LLM input.
- ``slog`` — structured logging.
"""

__version__ = "1.0.0"
