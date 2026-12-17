"""Scan history in SQLite (one file in the data directory)."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from .config import settings
from .models import DiffResult, ProjectResult, ScanResult

_lock = threading.Lock()
_conn: sqlite3.Connection | None = None
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  ecosystem TEXT,
  name TEXT,
  version TEXT,
  verdict TEXT,
  score INTEGER,
  headline TEXT,
  created_at TEXT,
  body TEXT NOT NULL,
  extra TEXT
);
CREATE INDEX IF NOT EXISTS scans_created ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS scans_pkg ON scans(ecosystem, name, version);
"""


def _db() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        path = Path(settings.data_dir) / "vigil.db"
        path.parent.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(path, check_same_thread=False)
        _conn.executescript(SCHEMA)
        _conn.execute("PRAGMA journal_mode=WAL")
    return _conn


def save(res: ScanResult | ProjectResult | DiffResult, extra: dict | None = None) -> None:
    if isinstance(res, ScanResult):
        row = (res.id, "package", res.ecosystem, res.name, res.version, res.verdict, res.score, res.headline)
    elif isinstance(res, ProjectResult):
        row = (res.id, "project", ",".join(res.ecosystems), res.name, None, res.verdict, res.score, res.headline)
    else:
        row = (res.id, "diff", res.ecosystem, res.name, f"{res.from_version}..{res.to_version}", res.verdict, res.score_to, res.headline)
    with _lock:
        _db().execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                      (*row, res.created_at.isoformat(), res.model_dump_json(), json.dumps(extra) if extra else None))
        _db().commit()


def get(scan_id: str) -> tuple[ScanResult | ProjectResult | DiffResult, dict] | None:
    with _lock:
        r = _db().execute("SELECT kind, body, extra FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not r:
        return None
    model = {"package": ScanResult, "project": ProjectResult, "diff": DiffResult}[r[0]]
    return model.model_validate_json(r[1]), json.loads(r[2]) if r[2] else {}


def history(limit: int = 100, kind: str | None = None, q: str | None = None) -> list[dict]:
    sql = "SELECT id, kind, ecosystem, name, version, verdict, score, headline, created_at FROM scans"
    where, args = [], []
    if kind:
        where.append("kind = ?")
        args.append(kind)
    if q:
        where.append("name LIKE ?")
        args.append(f"%{q}%")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY created_at DESC LIMIT ?"
    args.append(min(max(limit, 1), 1000))
    with _lock:
        rows = _db().execute(sql, args).fetchall()
    keys = ["id", "kind", "ecosystem", "name", "version", "verdict", "score", "headline", "created_at"]
    return [dict(zip(keys, r)) for r in rows]


def latest_for(eco: str, name: str, version: str, max_age_s: int) -> ScanResult | None:
    """A recent scan of the same package version (used as a cache)."""
    from datetime import datetime, timedelta, timezone
    since = (datetime.now(timezone.utc) - timedelta(seconds=max_age_s)).isoformat()
    with _lock:
        r = _db().execute("SELECT body FROM scans WHERE kind='package' AND ecosystem=? AND name=? AND version=? AND created_at > ? "
                          "ORDER BY created_at DESC LIMIT 1", (eco, name, version, since)).fetchone()
    return ScanResult.model_validate_json(r[0]) if r else None


def delete(scan_id: str) -> bool:
    with _lock:
        cur = _db().execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        _db().commit()
    return cur.rowcount > 0


def stats() -> dict:
    with _lock:
        rows = _db().execute("SELECT verdict, COUNT(*) FROM scans GROUP BY verdict").fetchall()
        total = _db().execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    return {"total": total, **{v: c for v, c in rows}}
