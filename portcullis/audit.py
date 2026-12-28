"""Tamper-evident audit log.

Each record's HMAC covers the previous record's HMAC, so changing, removing or reordering a
record breaks every link after it. Limit: cutting records off the *end* is not visible from the
chain alone, so `head` should be copied somewhere the writer cannot reach.
"""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def load_key(path: Path) -> bytes:
    if os.environ.get("PORTCULLIS_AUDIT_KEY"):
        return os.environ["PORTCULLIS_AUDIT_KEY"].encode()
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    return path.read_text().strip().encode()


class Audit:
    def __init__(self, db, key: bytes):
        self.key, self.lock = key, threading.Lock()
        self.db = sqlite3.connect(str(db), check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY, ts REAL, body TEXT, prev TEXT, mac TEXT)")
        self.db.commit()

    def _mac(self, id_, ts, body, prev):
        return hmac.new(self.key, json.dumps([id_, ts, body, prev]).encode(), hashlib.sha256).hexdigest()

    def add(self, event: dict) -> dict:
        body = json.dumps(event, ensure_ascii=False, sort_keys=True)
        with self.lock:
            last = self.db.execute("SELECT id, mac FROM log ORDER BY id DESC LIMIT 1").fetchone() or (0, GENESIS)
            id_, ts = last[0] + 1, round(time.time(), 3)
            mac = self._mac(id_, ts, body, last[1])
            self.db.execute("INSERT INTO log VALUES(?,?,?,?,?)", (id_, ts, body, last[1], mac))
            self.db.commit()
        return dict(event, id=id_, ts=ts, mac=mac)

    def rows(self, limit=100):
        with self.lock:
            r = self.db.execute("SELECT id, ts, body, prev, mac FROM log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return r

    def recent(self, limit=100):
        return [dict(json.loads(b), id=i, ts=t, prev=p, mac=m) for i, t, b, p, m in self.rows(limit)]

    def check(self, rows):
        """rows are oldest first and must begin at record 1. Return the first broken id, or None."""
        prev = GENESIS
        for n, (id_, ts, body, p, mac) in enumerate(rows, 1):
            if id_ != n or p != prev or not hmac.compare_digest(mac, self._mac(id_, ts, body, p)):
                return n
            prev = mac
        return None

    def verify(self):
        rows = self.rows(-1)[::-1]
        bad = self.check(rows)
        return dict(ok=bad is None, records=len(rows), broken_at=bad, head=rows[-1][4] if rows else GENESIS)

    def tamper_demo(self):
        """Edit one record in a copy held in memory and show that verification finds it."""
        rows = [list(r) for r in self.rows(-1)[::-1]]
        if not rows:
            return dict(ok=True, records=0, broken_at=None, edited=None)
        i = len(rows) // 2
        rows[i][2] = rows[i][2].replace('"block"', '"allow"') + " "
        return dict(ok=False, records=len(rows), edited=rows[i][0], broken_at=self.check(rows))
