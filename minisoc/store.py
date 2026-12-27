"""SQLite storage for alerts and their triage history."""
import hashlib
import json
import sqlite3
import threading
from pathlib import Path
from datetime import datetime, timezone

STATUSES = {"new": "New", "investigating": "Investigating",
            "true_positive": "Confirmed attack", "false_positive": "False alarm"}
LEVELS = ["critical", "high", "medium", "low"]
MAX_NOTE = 2000

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY,
  fingerprint TEXT UNIQUE NOT NULL,
  timestamp TEXT NOT NULL, rule_name TEXT, title TEXT, level TEXT, mitre TEXT, type TEXT,
  host TEXT, grp TEXT, count INTEGER, evidence TEXT,
  status TEXT NOT NULL DEFAULT 'new', note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS triage_log (
  id INTEGER PRIMARY KEY, alert_id INTEGER NOT NULL REFERENCES alerts(id),
  at TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(timestamp);
"""


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def fingerprint(alert):
    """Same alert from the same events -> same fingerprint, so re-running detection never duplicates."""
    ev = alert["evidence"]
    key = [alert["rule_name"], alert.get("group"), alert["timestamp"], ev[0]["timestamp"], len(ev)]
    return hashlib.sha256(json.dumps(key, sort_keys=True, default=str).encode()).hexdigest()


class Store:
    def __init__(self, path):
        # one connection shared by the dashboard's threads, guarded by a lock; WAL lets live mode write meanwhile
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()

    def add(self, alerts):
        """Insert new alerts; returns how many were new."""
        now, new = _now(), 0
        with self.lock, self.db:
            for a in alerts:
                cur = self.db.execute(
                    "INSERT OR IGNORE INTO alerts (fingerprint, timestamp, rule_name, title, level, mitre, type, host,"
                    " grp, count, evidence, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (fingerprint(a), a["timestamp"], a["rule_name"], a["title"], a["level"], json.dumps(a["mitre"]),
                     a["type"], a.get("host"), json.dumps(a.get("group") or {}), a["count"],
                     json.dumps(a["evidence"], default=str), now, now))
                new += cur.rowcount
        return new

    def _row(self, r):
        d = dict(r)
        d["mitre"], d["group"] = json.loads(d["mitre"]), json.loads(d.pop("grp"))
        d["evidence"] = json.loads(d["evidence"])
        return d

    def list(self, status=None, level=None, q=None, limit=500):
        sql, args = "SELECT * FROM alerts WHERE 1=1", []
        if status in STATUSES:
            sql += " AND status = ?"
            args.append(status)
        elif status == "open":
            sql += " AND status IN ('new', 'investigating')"
        if level in LEVELS:
            sql += " AND level = ?"
            args.append(level)
        if q:
            sql += " AND (title LIKE ? OR host LIKE ? OR grp LIKE ? OR mitre LIKE ? OR rule_name LIKE ?)"
            args += [f"%{q}%"] * 5
        sql += " ORDER BY timestamp DESC, id DESC LIMIT ?"
        args.append(limit)
        with self.lock:
            return [self._row(r) for r in self.db.execute(sql, args)]

    def get(self, alert_id):
        with self.lock:
            r = self.db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not r:
                return None
            d = self._row(r)
            d["history"] = [dict(h) for h in self.db.execute(
                "SELECT at, status, note FROM triage_log WHERE alert_id = ? ORDER BY id", (alert_id,))]
        return d

    def set_status(self, alert_id, status, note=""):
        if status not in STATUSES:
            raise ValueError(f"unknown status '{status}'")
        note = str(note)[:MAX_NOTE]
        now = _now()
        with self.lock, self.db:
            cur = self.db.execute("UPDATE alerts SET status = ?, note = ?, updated_at = ? WHERE id = ?",
                                  (status, note, now, alert_id))
            if cur.rowcount:
                self.db.execute("INSERT INTO triage_log (alert_id, at, status, note) VALUES (?,?,?,?)",
                                (alert_id, now, status, note))
        return bool(cur.rowcount)

    def counts(self):
        with self.lock:
            rows = self.db.execute("SELECT status, COUNT(*) n FROM alerts GROUP BY status").fetchall()
        out = {s: 0 for s in STATUSES}
        out.update({r["status"]: r["n"] for r in rows})
        return out
