# webscan — passive website security scanner

A genuinely runnable web application that performs **passive, non-destructive
security checks** on authorized public websites, with an SSRF-hardened fetch
layer, deterministic findings, optional AI-generated contextual analysis with
strict evidence citation, SQLite audit history, and escaped HTML/JSON reports.

```
Python 3.12 · FastAPI · SQLite · single-file UI (no build step)
128 automated tests (offline) + live end-to-end verification
```

---

## 1. Install

```bash
cd webscan
python3 -m venv .venv && source .venv/bin/activate   # optional
pip install -r requirements.txt
```

Python ≥ 3.10 is required; 3.12 was used for development and verification.
All Python dependencies install from PyPI. No Node dependencies are needed
unless you want the optional `zai_sdk` LLM bridge (see §6).

## 2. Run

```bash
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8017
```

Then open <http://127.0.0.1:8017/> — the UI (single-file HTML+JS) is served
from the same process. Verify with:

```bash
curl -s http://127.0.0.1:8017/api/health
# {"status":"ok","version":"1.0.0","scans":0,"ai":{"enabled":true,"available":true}}
```

## 3. Test

```bash
cd webscan
python3 -m pytest tests/ -q
# 128 passed   (all offline: loopback fixtures, mocked DNS, no API key)
```

Test coverage by suite:

| Suite | What it proves |
|---|---|
| `tests/test_netguard.py` (63) | SSRF policy: private/loopback/link-local/CGNAT/metadata/mapped-IPv6 blocked; decimal/octal/hex/short IPv4 encodings decoded and blocked; IDN normalization; userinfo/scheme/port rejection; DNS resolved once with all A/AAAA validated; pinned connects; redirects re-validated (never auto-followed); redirect cap; size/decompression caps; proxy env disabled |
| `tests/test_scanner.py` (19) | The 11 passive checks produce the exact deterministic findings against the offline fixture site; stable finding IDs; per-check error isolation |
| `tests/test_api.py` (21) | FastAPI end-to-end: authorization gate (403 without, scan with attestation), fixture scans, rate limiting (5 allowed → 429 with retry-after), schema validation (422), audit events, escaped HTML reports, SQLite round-trips |
| `tests/test_llm.py` (18) | AI output validation: unknown evidence IDs rejected, severity manipulation rejected, uncited statements rejected; LLM input is allowlist-only (no evidence values, secrets scrubbed); prompt-injection replies rejected; deterministic fallback on provider failure / validation failure / no providers; log secret redaction |
| `tests/test_reports.py` (7) | HTML escaping of hostile scanned content (`<script>` → entities), report structure, fallback AI section, plus a **live** z-ai CLI bridge test (skipped when the binary is absent) |

## 4. Use

### 4.1 Authorize a target (required before any public scan)

Three paths — all audit-logged:

- **DNS TXT proof**: `POST /api/authorize/token` to get a one-time token;
  publish `_webscan.<host> TXT "webscan-verify=<token>"`; then
  `POST /api/authorize/dns {url, token}`.
- **well-known file proof**: publish
  `/.well-known/webscan-<token>.txt` containing `webscan-verify <token>`;
  then `POST /api/authorize/well-known {url, token}`.
- **Explicit attestation**: `POST /api/authorize/attest
  {url, attestator_name, attestator_email, scope, reason}` — stored as an
  attestation record in the audit log.

```bash
# attestation example
curl -s -X POST http://127.0.0.1:8017/api/authorize/attest \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/","attestator_name":"Ops",
       "attestator_email":"ops@example.com","scope":"single-scan",
       "reason":"quarterly review"}'
# {"granted":true,"method":"attestation", ...}
```

### 4.2 Scan

```bash
curl -s -X POST http://127.0.0.1:8017/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/","ai_analysis":true}'
# {"scan_id":"scn-...","status":"submitted","poll":"/api/scan/scn-..."}
curl -s http://127.0.0.1:8017/api/scan/scn-...   # poll until completed
```

Statuses: `pending` → `analyzing` (AI step) → `completed` / `failed`.

Offline demo without any authorization (loopback fixture site only):

```bash
curl -s -X POST http://127.0.0.1:8017/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"url":"http://127.0.0.1:<fixture-port>/","fixture_mode":true}'
```

### 4.3 Reports

- `GET /api/report/<scan_id>.html` — self-contained HTML report
  (all scanned content HTML-escaped; observed facts, deterministic
  findings, and AI analysis rendered as separate, labeled sections)
- `GET /api/report/<scan_id>.json` — same content, structured

### 4.4 Other endpoints

`GET /api/scans` (history), `GET /api/audit` (audit tail),
`GET /api/limits` (your rate-limit bucket), `GET /api/ai/<scan_id>` /
`POST /api/ai/<scan_id>` (view/regenerate AI analysis),
`GET /api/authorizations` (stored grants).

## 5. Architecture

```
app/
  netguard.py     URL/IP/DNS policy + pinned connections (SSRF guard)
  safeclient.py   manual HTTP(S) client: validated redirects, caps
  findings.py     deterministic rule registry (30 rules, fixed severities)
  checks.py       the 11 passive checks
  scanner.py      scan orchestration (page + robots.txt + security.txt)
  authz.py        ownership verification (DNS TXT / well-known / attestation)
  storage.py      SQLite persistence (scans, findings, evidence, audit)
  ratelimit.py    token-bucket limiter (5 capacity, 1/30s refill)
  redact.py       secret scrubbing + LLM-input allowlist projection
  slog.py         JSON-lines structured logging (redacted)
  llm_service.py  AI layer: providers, citation validation, fallback
  reports.py      escaped HTML/JSON report rendering
  main.py         FastAPI app (all endpoints)
  static/index.html  single-file UI
  fixtures.py     offline fixture site (loopback) for tests/demo
llm/zai_bridge_call.mjs  optional Node bridge for z-ai-web-dev-sdk
tests/            128 automated tests
```

### Security design decisions

- **SSRF**: DNS is resolved once per host; every A/AAAA record must be
  public; connections dial the pinned IP while preserving Host header and
  TLS SNI; redirects are followed only after full re-validation (max 5);
  alternative IPv4 encodings (decimal/octal/hex/short) are decoded before
  resolution and blocked when private; IPv4-mapped IPv6 and cloud metadata
  ranges are blocked; proxy env vars are cleared at import.
- **Authorization**: public scans require DNS TXT / well-known proof or an
  explicit attestation record; every decision is audit-logged.
- **Passive-only**: one page fetch + robots.txt + security.txt; no
  exploitation, fuzzing or brute forcing.
- **AI safety**: LLM input is an allowlist projection (no raw page content,
  no header/cookie values; everything scrubbed); output must cite existing
  evidence IDs and never touch severity, otherwise the whole section is
  rejected and replaced by deterministic fallback text; AI text is
  rendered escaped and clearly labeled.
- **Output safety**: all scanned content is HTML-escaped in UI and reports;
  secrets are scrubbed from logs.

## 6. AI layer

Providers are auto-detected in this order:

1. `zai_cli` — the `z-ai` CLI (uses z-ai-web-dev-sdk under the hood;
   available in this sandbox, no OpenAI key needed)
2. `zai_sdk` — direct Node bridge (`llm/zai_bridge_call.mjs`), requires
   `node` + `z-ai-web-dev-sdk`
3. `openai` — OpenAI-compatible endpoint (needs `OPENAI_API_KEY`,
   optional `OPENAI_BASE_URL`, `OPENAI_MODEL`)
4. none — deterministic fallback only (fully offline)

Everything works offline without any API key: the fallback is always
available and the offline tests never call a provider.

## 7. Configuration

`app/main.py:CONFIG` — db path, fixture mode, LLM on/off, scan timeouts
(connect/read/total). All scan timeouts are configurable per deployment.

## 8. Known limits

- No JavaScript rendering: body checks inspect the served HTML only
  (by design — passive).
- TLS findings require a verified HTTPS connection (SNI/CA checks).
- The AI summary depends on provider availability; the deterministic
  fallback always keeps reports complete.

## 9. Verified end-to-end (2026-12-16)

- `pytest tests/ -q` → **128 passed**
- Live server on :8017: health OK; unauthorized scan → 403;
  `http://169.254.169.254/...` → 400 policy block;
  `http://2130706433/` (decimal loopback) → 400 policy block;
  attestation granted; live scan of `https://example.com/` completed
  (8 deterministic findings, DNS-pinned IP, TLSv1.3) with real LLM
  analysis (every statement cited valid evidence IDs); HTML report
  generated; offline fixture scan produced 15 findings; audit log
  captured all events. See `verification_log.txt`.
- Browser (headless Chromium) verification of the UI: page renders with
  no JS errors; a fixture scan submitted from the UI produced the full
  report (severity badges, evidence details, AI statements with evidence
  citations, links to HTML/JSON reports). One JS syntax error found and
  fixed during this check (`api()` error-message chain).
