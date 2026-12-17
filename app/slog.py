"""slog — structured (JSON lines) logging with secret redaction.

Every record: ts, level, event, plus fields. All string fields pass
through redact.scrub so no secrets land in logs. Logs go to stderr as
one JSON object per line (easy to ship/parse), plus an in-memory ring
buffer for the UI.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from collections import deque
from typing import Optional

from . import redact


_LEVELS = {"debug": 10, "info": 20, "warn": 30, "error": 40}


_SENSITIVE_KEYS = {
    "token", "secret", "password", "passwd", "passphrase", "api_key",
    "apikey", "key", "authorization", "cookie", "credentials", "sessionid",
    "sid", "jwt", "bearer",
}


class StructuredLogger:
    def __init__(self, level: str = "info", stream=None,
                 ring_size: int = 500):
        self.level = _LEVELS.get(level, 20)
        self.stream = stream or sys.stderr
        self._lock = threading.Lock()
        self._ring: deque = deque(maxlen=ring_size)

    def log(self, level: str, event: str, **fields) -> None:
        lvl = _LEVELS.get(level, 20)
        if lvl < self.level:
            return
        record = {
            "ts": time.time(),
            "level": level,
            "event": event,
        }
        for k, v in fields.items():
            if isinstance(v, str):
                v = redact.scrub(v)
            if k.lower() in _SENSITIVE_KEYS:
                v = "[REDACTED]"
            record[k] = v
        line = json.dumps(record, default=str, ensure_ascii=False)
        with self._lock:
            self._ring.append(record)
            try:
                self.stream.write(line + "\n")
                self.stream.flush()
            except Exception:
                pass  # logging must never crash the app

    def debug(self, event: str, **f):
        self.log("debug", event, **f)

    def info(self, event: str, **f):
        self.log("info", event, **f)

    def warn(self, event: str, **f):
        self.log("warn", event, **f)

    def error(self, event: str, **f):
        self.log("error", event, **f)

    def tail(self, n: int = 50) -> list:
        with self._lock:
            return list(self._ring)[-n:]


logger = StructuredLogger(level="info")


def get_logger() -> StructuredLogger:
    return logger
