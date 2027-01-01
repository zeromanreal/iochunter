"""SQLite storage for feed indicators, feed state and cached lookups."""

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

MANUAL = "my-list"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS indicators (
    value TEXT NOT NULL, source TEXT NOT NULL, type TEXT NOT NULL,
    context TEXT NOT NULL DEFAULT '', first_seen REAL NOT NULL, last_seen REAL NOT NULL,
    PRIMARY KEY (value, source)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS by_source ON indicators (source, last_seen);
CREATE TABLE IF NOT EXISTS feeds (
    id TEXT PRIMARY KEY, attempted REAL, updated REAL, error TEXT
);
CREATE TABLE IF NOT EXISTS lookups (
    value TEXT NOT NULL, provider TEXT NOT NULL, result TEXT NOT NULL, fetched REAL NOT NULL,
    PRIMARY KEY (value, provider)
);
"""


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        with self._db() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(_SCHEMA)

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def save(self, source, rows, *, replace=False, max_age=None):
        """Upsert (type, value, context) rows for one source.

        replace removes rows missing from this batch; max_age removes rows not
        seen for that many seconds.
        """
        now = time.time()
        with self._db() as db:
            db.executemany(
                """INSERT INTO indicators VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT (value, source) DO UPDATE
                   SET context = excluded.context, last_seen = excluded.last_seen""",
                ((value, source, kind, context, now, now) for kind, value, context in rows),
            )
            if replace:
                db.execute(
                    "DELETE FROM indicators WHERE source = ? AND last_seen < ?", (source, now)
                )
            elif max_age:
                db.execute(
                    "DELETE FROM indicators WHERE source = ? AND last_seen < ?",
                    (source, now - max_age),
                )

    def remove(self, source, value):
        with self._db() as db:
            db.execute("DELETE FROM indicators WHERE source = ? AND value = ?", (source, value))

    def list_source(self, source, limit=1000):
        with self._db() as db:
            rows = db.execute(
                "SELECT value, type, context, first_seen FROM indicators"
                " WHERE source = ? ORDER BY first_seen DESC LIMIT ?",
                (source, limit),
            )
            return [dict(r) for r in rows]

    def match(self, values) -> dict[str, list[dict]]:
        values = list(set(values))
        found: dict[str, list[dict]] = {}
        with self._db() as db:
            for i in range(0, len(values), 500):
                chunk = values[i : i + 500]
                marks = ",".join("?" * len(chunk))
                for r in db.execute(
                    f"SELECT value, type, source, context FROM indicators WHERE value IN ({marks})",
                    chunk,
                ):
                    found.setdefault(r["value"], []).append(dict(r))
        return found

    def counts(self) -> dict[str, int]:
        with self._db() as db:
            return dict(
                db.execute("SELECT source, COUNT(*) FROM indicators GROUP BY source").fetchall()
            )

    def feed_states(self) -> dict[str, dict]:
        with self._db() as db:
            return {r["id"]: dict(r) for r in db.execute("SELECT * FROM feeds")}

    def set_feed_state(self, feed_id, error=None):
        now = time.time()
        with self._db() as db:
            db.execute(
                """INSERT INTO feeds VALUES (?, ?, ?, ?) ON CONFLICT (id) DO UPDATE
                   SET attempted = excluded.attempted, error = excluded.error,
                       updated = COALESCE(excluded.updated, updated)""",
                (feed_id, now, None if error else now, error),
            )

    def cached_lookup(self, value, provider, max_age):
        with self._db() as db:
            row = db.execute(
                "SELECT result FROM lookups WHERE value = ? AND provider = ? AND fetched > ?",
                (value, provider, time.time() - max_age),
            ).fetchone()
        return json.loads(row["result"]) if row else None

    def cache_lookup(self, value, provider, result):
        with self._db() as db:
            db.execute(
                "INSERT OR REPLACE INTO lookups VALUES (?, ?, ?, ?)",
                (value, provider, json.dumps(result), time.time()),
            )
