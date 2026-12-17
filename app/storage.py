"""storage — SQLite persistence for scans, findings, evidence, audit log.

Schema (migrated idempotently on startup):

- ``scans``        one row per scan request (status, url, params, result JSON)
- ``findings``     one row per finding, linked to scan
- ``evidence``     one row per evidence record, linked to finding
- ``audit_log``    append-only audit trail of every security-relevant event
                   (authorization grants, scans, report generation, LLM use)
- ``authorizations`` verified ownership/attestation records per host

All writes are transactional; JSON payloads of results keep the full
deterministic report for later re-rendering.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Optional

DEFAULT_DB = Path(__file__).resolve().parent.parent / "webscan.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT UNIQUE NOT NULL,
    url TEXT NOT NULL,
    final_url TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    error TEXT NOT NULL DEFAULT '',
    requested_at REAL NOT NULL,
    finished_at REAL NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    page_status INTEGER NOT NULL DEFAULT 0,
    params_json TEXT NOT NULL DEFAULT '{}',
    result_json TEXT NOT NULL DEFAULT '{}',
    ai_analysis_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    cwe TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    value TEXT NOT NULL DEFAULT '',
    status INTEGER,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    event TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS authorizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    method TEXT NOT NULL,           -- dns-txt | well-known | attestation
    detail_json TEXT NOT NULL DEFAULT '{}',
    granted_at REAL NOT NULL,
    expires_at REAL NOT NULL DEFAULT 0,   -- 0 = no expiry
    UNIQUE(host, method)
);

CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_evidence_scan ON evidence(scan_id);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
"""


class Storage:
    """Thread-safe SQLite wrapper (WAL, check_same_thread=False + lock)."""

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path or DEFAULT_DB)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    # -- low-level ------------------------------------------------------

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def query(self, sql: str, params: tuple = ()) -> list:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def close(self):
        with self._lock:
            self._conn.close()

    # -- scans ----------------------------------------------------------

    def create_scan(self, scan_id: str, url: str, params: dict) -> None:
        self.execute(
            "INSERT INTO scans (scan_id, url, status, requested_at, params_json) "
            "VALUES (?, ?, 'pending', ?, ?)",
            (scan_id, url, time.time(), json.dumps(params)),
        )

    def update_scan(self, scan_id: str, report: dict) -> None:
        self.execute(
            "UPDATE scans SET final_url=?, status=?, error=?, finished_at=?, "
            "duration_ms=?, page_status=?, result_json=? WHERE scan_id=?",
            (report.get("final_url", ""), report.get("status", ""),
             report.get("error", ""), report.get("finished_at", 0),
             report.get("duration_ms", 0), report.get("page_status", 0),
             json.dumps(report), scan_id),
        )

    def set_ai_analysis(self, scan_id: str, ai_json: dict) -> None:
        self.execute(
            "UPDATE scans SET ai_analysis_json=? WHERE scan_id=?",
            (json.dumps(ai_json), scan_id),
        )

    def get_scan(self, scan_id: str) -> Optional[dict]:
        rows = self.query("SELECT * FROM scans WHERE scan_id=?", (scan_id,))
        if not rows:
            return None
        row = rows[0]
        d = dict(row)
        d["params"] = json.loads(d.pop("params_json") or "{}")
        d["result"] = json.loads(d.pop("result_json") or "{}")
        d["ai_analysis"] = json.loads(d.pop("ai_analysis_json") or "{}")
        return d

    def list_scans(self, limit: int = 50, offset: int = 0) -> list:
        rows = self.query(
            "SELECT scan_id, url, final_url, status, requested_at, "
            "finished_at, duration_ms, page_status, error FROM scans "
            "ORDER BY requested_at DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return [dict(r) for r in rows]

    def scan_count(self) -> int:
        return self.query("SELECT COUNT(*) AS n FROM scans")[0]["n"]

    # -- findings / evidence --------------------------------------------

    def save_findings(self, scan_id: str, findings: list) -> None:
        rows_f, rows_e = [], []
        for f in findings:
            rows_f.append((scan_id, f["id"], f["rule_id"], f["rule_name"],
                           f["severity"], f["category"], f["description"],
                           f["remediation"], f["cwe"], f["url"],
                           json.dumps(f["evidence_ids"])))
            for e in f.get("evidence", []):
                rows_e.append((scan_id, e["id"], e["source"], e["kind"],
                               e["name"], e["value"], e.get("status")))
        with self._lock:
            self._conn.executemany(
                "INSERT INTO findings (scan_id, finding_id, rule_id, rule_name, "
                "severity, category, description, remediation, cwe, url, "
                "evidence_ids_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows_f)
            self._conn.executemany(
                "INSERT INTO evidence (scan_id, evidence_id, source, kind, "
                "name, value, status) VALUES (?,?,?,?,?,?,?)", rows_e)
            self._conn.commit()

    def findings_for_scan(self, scan_id: str) -> list:
        rows = self.query(
            "SELECT * FROM findings WHERE scan_id=? ORDER BY id", (scan_id,))
        out = []
        for r in rows:
            d = dict(r)
            d["evidence_ids"] = json.loads(d.pop("evidence_ids_json") or "[]")
            ev = self.query(
                "SELECT evidence_id, source, kind, name, value, status "
                "FROM evidence WHERE scan_id=? ORDER BY id", (scan_id,))
            d["evidence"] = [dict(e) for e in ev]
            out.append(d)
        return out

    # -- audit ----------------------------------------------------------

    def audit(self, event: str, detail: dict | None = None) -> None:
        self.execute(
            "INSERT INTO audit_log (ts, event, detail_json) VALUES (?, ?, ?)",
            (time.time(), event, json.dumps(detail or {})),
        )

    def audit_tail(self, limit: int = 100) -> list:
        rows = self.query(
            "SELECT ts, event, detail_json FROM audit_log "
            "ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(ts=r["ts"], event=r["event"],
                     detail=json.loads(r["detail_json"])) for r in rows]

    # -- authorizations ---------------------------------------------------

    def save_authorization(self, host: str, method: str, detail: dict,
                           expires_at: float = 0.0) -> None:
        self.execute(
            "INSERT OR REPLACE INTO authorizations "
            "(host, method, detail_json, granted_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (host, method, json.dumps(detail), time.time(), expires_at),
        )

    def get_authorization(self, host: str) -> Optional[dict]:
        rows = self.query(
            "SELECT * FROM authorizations WHERE host=? ORDER BY granted_at DESC",
            (host,))
        if not rows:
            return None
        # any non-expired record qualifies
        import time as _t
        for r in rows:
            if not r["expires_at"] or r["expires_at"] > _t.time():
                d = dict(r)
                d["detail"] = json.loads(d.pop("detail_json"))
                return d
        return None

    def list_authorizations(self) -> list:
        rows = self.query("SELECT * FROM authorizations ORDER BY granted_at DESC")
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d.pop("detail_json"))
            out.append(d)
        return out
