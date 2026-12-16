"""История сообщений. Входящая запись и защита от дублей коммитятся вместе."""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path


def text_bytes(text: str, limit: int) -> bytes:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("empty message")
    data = text.encode("utf-8")
    if len(data) > limit:
        raise ValueError(f"message exceeds {limit} UTF-8 bytes")
    return data


class History:
    def __init__(self, state: Path):
        self.path = state / "messages.sqlite3"

    def _open(self):
        db = sqlite3.connect(self.path, timeout=1)
        db.row_factory = sqlite3.Row
        db.execute("""CREATE TABLE IF NOT EXISTS messages (
            ts REAL, direction TEXT, peer TEXT, message_id TEXT, text TEXT,
            tunnel_id TEXT, route TEXT, status TEXT,
            UNIQUE(direction, peer, message_id))""")
        return db

    def save(self, direction: str, peer: str, mid: str, text: str,
             tid: str, route: list[str], status: str) -> bool:
        with closing(self._open()) as db, db:
            cur = db.execute("INSERT OR IGNORE INTO messages VALUES (?,?,?,?,?,?,?,?)",
                             (time.time(), direction, peer, mid, text, tid,
                              json.dumps(route), status))
            if cur.rowcount:
                return True
            old = db.execute("SELECT text FROM messages WHERE direction=? AND peer=? AND message_id=?",
                             (direction, peer, mid)).fetchone()
            if old["text"] != text:
                raise ValueError("message_id reused with different text")
            return False

    def read(self, limit=100) -> list[dict]:
        if not self.path.exists():
            return []
        with closing(self._open()) as db:
            rows = db.execute("SELECT * FROM messages ORDER BY rowid DESC LIMIT ?",
                              (max(1, min(limit, 1000)),)).fetchall()
        return [dict(dict(row), route=json.loads(row["route"])) for row in reversed(rows)]
