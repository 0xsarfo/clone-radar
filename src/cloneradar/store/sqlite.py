"""SQLite storage: zero setup, for running Clone Radar on a laptop.

Same API and same view names as the Postgres backend. Timestamps are stored as
ISO-8601 UTC text ('2026-12-08T03:04:05Z'), which sorts correctly; arrays as JSON.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import aiosqlite

from .base import SIGHTING_FIELDS, Store, iso

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS sightings (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    issued_at        TEXT NOT NULL,
    logged_at        TEXT NOT NULL,
    ingested_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    hostname         TEXT NOT NULL,
    unicode_hostname TEXT NOT NULL,
    registrable      TEXT NOT NULL,
    brand_id         TEXT NOT NULL,
    keyword          TEXT NOT NULL,
    score            INTEGER NOT NULL,
    severity         TEXT NOT NULL,
    techniques       TEXT NOT NULL,
    reasons          TEXT NOT NULL,
    lures            TEXT NOT NULL DEFAULT '[]',
    is_idn           INTEGER NOT NULL DEFAULT 0,
    is_precert       INTEGER NOT NULL,
    issuer           TEXT,
    not_after        TEXT,
    serial           TEXT NOT NULL,
    cert_key         TEXT NOT NULL,
    san_count        INTEGER NOT NULL,
    other_names      TEXT NOT NULL DEFAULT '[]',
    log_slug         TEXT NOT NULL,
    log_index        INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS sightings_dedupe ON sightings (cert_key, brand_id, hostname, issued_at);
CREATE INDEX IF NOT EXISTS sightings_brand_time ON sightings (brand_id, issued_at);
CREATE INDEX IF NOT EXISTS sightings_issued ON sightings (issued_at);
CREATE INDEX IF NOT EXISTS sightings_registrable ON sightings (registrable);
CREATE TABLE IF NOT EXISTS scan_stats (
    ts TEXT NOT NULL, log_slug TEXT NOT NULL, entries INTEGER NOT NULL, names INTEGER NOT NULL,
    matches INTEGER NOT NULL, parse_errors INTEGER NOT NULL DEFAULT 0, lag_seconds REAL
);
CREATE INDEX IF NOT EXISTS scan_stats_ts ON scan_stats (ts);
CREATE TABLE IF NOT EXISTS log_cursors (
    log_slug TEXT PRIMARY KEY, url TEXT NOT NULL, kind TEXT NOT NULL, next_index INTEGER NOT NULL,
    tree_size INTEGER NOT NULL, updated_at TEXT NOT NULL
);
CREATE VIEW IF NOT EXISTS sightings_hourly AS
    SELECT strftime('%Y-%m-%dT%H:00:00Z', issued_at) AS bucket, brand_id, severity,
           count(*) AS sightings, max(score) AS max_score
    FROM sightings GROUP BY 1, 2, 3;
CREATE VIEW IF NOT EXISTS scan_stats_minutely AS
    SELECT strftime('%Y-%m-%dT%H:%M:00Z', ts) AS bucket, sum(entries) AS entries,
           sum(names) AS names, sum(matches) AS matches
    FROM scan_stats GROUP BY 1;
"""

JSON_COLS = ("techniques", "reasons", "lures", "other_names")
BOOL_COLS = ("is_idn", "is_precert")
COLUMNS = "id, " + ", ".join(SIGHTING_FIELDS) + ", ingested_at"


def _ts(v) -> str | None:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(v)


def _cutoff(hours: float = 0, minutes: float = 0) -> str:
    return _ts(datetime.now(timezone.utc) - timedelta(hours=hours, minutes=minutes))  # type: ignore[return-value]


def _row(r: aiosqlite.Row) -> dict:
    out = dict(r)
    for k in JSON_COLS:
        if k in out and isinstance(out[k], str):
            out[k] = json.loads(out[k])
    for k in BOOL_COLS:
        if k in out:
            out[k] = bool(out[k])
    return out


class SQLiteStore(Store):
    kind = "sqlite"

    def __init__(self, path: str):
        self.path = path
        self.db: aiosqlite.Connection | None = None

    async def init(self) -> None:
        self.db = await aiosqlite.connect(self.path)
        self.db.row_factory = aiosqlite.Row
        await self.db.executescript(SCHEMA)
        await self.db.commit()

    async def close(self) -> None:
        if self.db is not None:
            await self.db.close()
            self.db = None

    async def _fetch(self, sql: str, params=()) -> list[dict]:
        assert self.db is not None, "store not initialised"
        async with self.db.execute(sql, params) as cur:
            return [_row(r) for r in await cur.fetchall()]

    # -- writes ---------------------------------------------------------------
    async def insert_sightings(self, rows: list[dict]) -> int:
        if not rows:
            return 0
        assert self.db is not None
        cols = ", ".join(SIGHTING_FIELDS)
        ph = ", ".join(["?"] * len(SIGHTING_FIELDS))
        before = self.db.total_changes
        values = []
        for r in rows:
            v = []
            for f in SIGHTING_FIELDS:
                x = r[f]
                if f in JSON_COLS:
                    x = json.dumps(list(x), ensure_ascii=False)
                elif f in ("issued_at", "logged_at", "not_after"):
                    x = _ts(x)
                elif f in BOOL_COLS:
                    x = int(bool(x))
                v.append(x)
            values.append(v)
        await self.db.executemany(f"INSERT OR IGNORE INTO sightings ({cols}) VALUES ({ph})", values)
        await self.db.commit()
        return self.db.total_changes - before

    async def insert_scan_stats(self, rows: list[dict]) -> None:
        if not rows:
            return
        assert self.db is not None
        await self.db.executemany(
            "INSERT INTO scan_stats (ts, log_slug, entries, names, matches, parse_errors, lag_seconds) VALUES (?,?,?,?,?,?,?)",
            [(_ts(r["ts"]), r["log_slug"], r["entries"], r["names"], r["matches"], r.get("parse_errors", 0), r.get("lag_seconds")) for r in rows],
        )
        await self.db.commit()

    async def get_cursor(self, log_slug: str) -> int | None:
        rows = await self._fetch("SELECT next_index FROM log_cursors WHERE log_slug = ?", (log_slug,))
        return rows[0]["next_index"] if rows else None

    async def set_cursor(self, log_slug: str, next_index: int, tree_size: int, url: str, kind: str) -> None:
        assert self.db is not None
        await self.db.execute(
            """INSERT INTO log_cursors (log_slug, url, kind, next_index, tree_size, updated_at) VALUES (?,?,?,?,?,?)
               ON CONFLICT (log_slug) DO UPDATE SET next_index = excluded.next_index, tree_size = excluded.tree_size,
               url = excluded.url, kind = excluded.kind, updated_at = excluded.updated_at""",
            (log_slug, url, kind, next_index, tree_size, _cutoff()),
        )
        await self.db.commit()

    # -- reads ----------------------------------------------------------------
    async def recent(self, *, limit=50, brand=None, min_score=0, hours=None, before_id=None) -> list[dict]:
        where, params = ["score >= ?"], [min_score]
        if brand:
            where.append("brand_id = ?")
            params.append(brand)
        if hours:
            where.append("issued_at > ?")
            params.append(_cutoff(hours=float(hours)))
        if before_id:
            where.append("id < ?")
            params.append(before_id)
        params.append(min(int(limit), 500))
        return await self._fetch(f"SELECT {COLUMNS} FROM sightings WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ?", params)

    async def after(self, after_id: int, limit: int = 100) -> list[dict]:
        return await self._fetch(f"SELECT {COLUMNS} FROM sightings WHERE id > ? ORDER BY id ASC LIMIT ?", (after_id, limit))

    async def max_id(self) -> int:
        rows = await self._fetch("SELECT coalesce(max(id), 0) AS m FROM sightings")
        return int(rows[0]["m"])

    async def hourly(self, *, hours=48, brand=None) -> list[dict]:
        sql = "SELECT bucket, brand_id, severity, sightings, max_score FROM sightings_hourly WHERE bucket > ?"
        params: list = [_cutoff(hours=hours)]
        if brand:
            sql += " AND brand_id = ?"
            params.append(brand)
        return await self._fetch(sql + " ORDER BY bucket", params)

    async def brand_summary(self, *, hours=24 * 7) -> list[dict]:
        return await self._fetch(
            """SELECT brand_id, count(*) AS sightings, count(DISTINCT registrable) AS domains,
                      max(score) AS max_score, max(issued_at) AS last_seen,
                      sum(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END) AS high
               FROM sightings WHERE issued_at > ? GROUP BY brand_id ORDER BY high DESC, sightings DESC""",
            (_cutoff(hours=hours),),
        )

    async def totals(self, *, hours=24) -> dict:
        cut = _cutoff(hours=hours)
        s = await self._fetch(
            """SELECT count(*) AS sightings, count(DISTINCT registrable) AS domains, count(DISTINCT brand_id) AS brands,
                      sum(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical
               FROM sightings WHERE issued_at > ?""",
            (cut,),
        )
        c = await self._fetch("SELECT coalesce(sum(entries),0) AS entries, coalesce(sum(names),0) AS names FROM scan_stats WHERE ts > ?", (cut,))
        a = await self._fetch("SELECT count(*) AS n FROM sightings")
        out = dict(s[0])
        out["critical"] = out["critical"] or 0
        return {**out, "entries": int(c[0]["entries"]), "names": int(c[0]["names"]), "all_time": a[0]["n"],
                "hours": hours, "timescale": False, "backend": "sqlite"}

    async def scan_rate(self, *, minutes=60) -> list[dict]:
        return await self._fetch(
            "SELECT bucket, entries, names, matches FROM scan_stats_minutely WHERE bucket > ? ORDER BY bucket",
            (_cutoff(minutes=minutes),),
        )

    async def domain_history(self, registrable: str) -> list[dict]:
        return await self._fetch(f"SELECT {COLUMNS} FROM sightings WHERE registrable = ? ORDER BY issued_at DESC LIMIT 200", (registrable.lower(),))

    async def cursors(self) -> list[dict]:
        return await self._fetch("SELECT log_slug, url, kind, next_index, tree_size, updated_at FROM log_cursors ORDER BY log_slug")


    async def log_rates(self, *, minutes: int = 2) -> list[dict]:
        return await self._fetch(
            """SELECT log_slug, sum(entries) AS entries,
                      (SELECT lag_seconds FROM scan_stats s2 WHERE s2.log_slug = s.log_slug ORDER BY ts DESC LIMIT 1) AS lag_seconds
               FROM scan_stats s WHERE ts > ? GROUP BY log_slug""",
            (_cutoff(minutes=minutes),),
        )


__all__ = ["SQLiteStore", "iso"]
