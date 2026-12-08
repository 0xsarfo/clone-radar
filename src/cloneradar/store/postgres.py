"""PostgreSQL storage, with TimescaleDB features when the extension is available (Tiger Cloud).

With TimescaleDB:
  * `sightings` and `scan_stats` are hypertables partitioned on time.
  * `sightings_hourly` and `scan_stats_minutely` are continuous aggregates with
    real-time aggregation on, so dashboards read small rollups that stay current.
  * scan_stats is compressed after 7 days and dropped after 90.
Without it, the same names exist as ordinary views, so every query works unchanged.
"""

from __future__ import annotations

import logging

from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from .base import SIGHTING_FIELDS, Store, iso

log = logging.getLogger(__name__)

TABLES = """
CREATE TABLE IF NOT EXISTS sightings (
    id               bigserial,
    issued_at        timestamptz NOT NULL,
    logged_at        timestamptz NOT NULL,
    ingested_at      timestamptz NOT NULL DEFAULT now(),
    hostname         text        NOT NULL,
    unicode_hostname text        NOT NULL,
    registrable      text        NOT NULL,
    brand_id         text        NOT NULL,
    keyword          text        NOT NULL,
    score            smallint    NOT NULL,
    severity         text        NOT NULL,
    techniques       text[]      NOT NULL,
    reasons          text[]      NOT NULL,
    lures            text[]      NOT NULL DEFAULT '{}',
    is_idn           boolean     NOT NULL DEFAULT false,
    is_precert       boolean     NOT NULL,
    issuer           text,
    not_after        timestamptz,
    serial           text        NOT NULL,
    cert_key         text        NOT NULL,
    san_count        integer     NOT NULL,
    other_names      text[]      NOT NULL DEFAULT '{}',
    log_slug         text        NOT NULL,
    log_index        bigint      NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_stats (
    ts           timestamptz NOT NULL,
    log_slug     text        NOT NULL,
    entries      integer     NOT NULL,
    names        integer     NOT NULL,
    matches      integer     NOT NULL,
    parse_errors integer     NOT NULL DEFAULT 0,
    lag_seconds  real
);
CREATE TABLE IF NOT EXISTS log_cursors (
    log_slug   text PRIMARY KEY,
    url        text NOT NULL,
    kind       text NOT NULL,
    next_index bigint NOT NULL,
    tree_size  bigint NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
"""

INDEXES = """
CREATE UNIQUE INDEX IF NOT EXISTS sightings_dedupe ON sightings (cert_key, brand_id, hostname, issued_at);
CREATE INDEX IF NOT EXISTS sightings_id ON sightings (id);
CREATE INDEX IF NOT EXISTS sightings_brand_time ON sightings (brand_id, issued_at DESC);
CREATE INDEX IF NOT EXISTS sightings_registrable ON sightings (registrable);
CREATE INDEX IF NOT EXISTS scan_stats_ts ON scan_stats (ts DESC);
"""

TIMESCALE = [
    "SELECT create_hypertable('sightings', 'issued_at', chunk_time_interval => INTERVAL '7 days', if_not_exists => true, migrate_data => true)",
    "SELECT create_hypertable('scan_stats', 'ts', chunk_time_interval => INTERVAL '1 day', if_not_exists => true, migrate_data => true)",
    """CREATE MATERIALIZED VIEW IF NOT EXISTS sightings_hourly WITH (timescaledb.continuous) AS
       SELECT time_bucket(INTERVAL '1 hour', issued_at) AS bucket, brand_id, severity,
              count(*) AS sightings, max(score) AS max_score
       FROM sightings GROUP BY bucket, brand_id, severity WITH NO DATA""",
    "ALTER MATERIALIZED VIEW sightings_hourly SET (timescaledb.materialized_only = false)",
    """SELECT add_continuous_aggregate_policy('sightings_hourly', start_offset => INTERVAL '30 days',
       end_offset => INTERVAL '1 hour', schedule_interval => INTERVAL '10 minutes', if_not_exists => true)""",
    """CREATE MATERIALIZED VIEW IF NOT EXISTS scan_stats_minutely WITH (timescaledb.continuous) AS
       SELECT time_bucket(INTERVAL '1 minute', ts) AS bucket, sum(entries)::bigint AS entries,
              sum(names)::bigint AS names, sum(matches)::bigint AS matches
       FROM scan_stats GROUP BY bucket WITH NO DATA""",
    "ALTER MATERIALIZED VIEW scan_stats_minutely SET (timescaledb.materialized_only = false)",
    """SELECT add_continuous_aggregate_policy('scan_stats_minutely', start_offset => INTERVAL '2 days',
       end_offset => INTERVAL '2 minutes', schedule_interval => INTERVAL '1 minute', if_not_exists => true)""",
    "ALTER TABLE scan_stats SET (timescaledb.compress, timescaledb.compress_segmentby = 'log_slug')",
    "SELECT add_compression_policy('scan_stats', INTERVAL '7 days', if_not_exists => true)",
    "SELECT add_retention_policy('scan_stats', INTERVAL '90 days', if_not_exists => true)",
]

PLAIN_VIEWS = [
    """CREATE OR REPLACE VIEW sightings_hourly AS
       SELECT date_trunc('hour', issued_at) AS bucket, brand_id, severity,
              count(*) AS sightings, max(score) AS max_score
       FROM sightings GROUP BY 1, 2, 3""",
    """CREATE OR REPLACE VIEW scan_stats_minutely AS
       SELECT date_trunc('minute', ts) AS bucket, sum(entries)::bigint AS entries,
              sum(names)::bigint AS names, sum(matches)::bigint AS matches
       FROM scan_stats GROUP BY 1""",
]

COLUMNS = "id, " + ", ".join(SIGHTING_FIELDS) + ", ingested_at"


def _row(r: dict) -> dict:
    out = dict(r)
    for k in ("issued_at", "logged_at", "ingested_at", "not_after", "bucket"):
        if k in out:
            out[k] = iso(out[k])
    return out


class PostgresStore(Store):
    kind = "postgres"

    def __init__(self, dsn: str, min_size: int = 3, max_size: int = 8):
        self.dsn = dsn
        self.pool = AsyncConnectionPool(dsn, min_size=min_size, max_size=max_size, open=False,
                                        kwargs={"row_factory": dict_row, "autocommit": True})
        self.timescale = False

    async def init(self) -> None:
        await self.pool.open()
        async with self.pool.connection() as conn:
            try:
                await conn.execute("CREATE EXTENSION IF NOT EXISTS timescaledb")
            except Exception as exc:  # extension not installed on this server
                log.info("TimescaleDB not available (%s); using plain PostgreSQL", str(exc).splitlines()[0])
            cur = await conn.execute("SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'")
            row = await cur.fetchone()
            self.timescale = row is not None
            await conn.execute(TABLES)
            await conn.execute(INDEXES)
            if self.timescale:
                log.info("TimescaleDB %s: hypertables + continuous aggregates", row["extversion"])
                for stmt in TIMESCALE:
                    try:
                        await conn.execute(stmt)
                    except Exception as exc:
                        # Policies already present or features restricted on a plan: keep going.
                        log.warning("timescale setup step skipped: %s", str(exc).splitlines()[0])
            else:
                for stmt in PLAIN_VIEWS:
                    await conn.execute(stmt)

    async def close(self) -> None:
        await self.pool.close()

    async def _fetch(self, sql: str, params=()) -> list[dict]:
        async with self.pool.connection() as conn:
            cur = await conn.execute(sql, params)
            return [_row(r) for r in await cur.fetchall()]

    # -- writes ---------------------------------------------------------------
    async def insert_sightings(self, rows: list[dict]) -> int:
        if not rows:
            return 0
        cols = ", ".join(SIGHTING_FIELDS)
        ph = ", ".join(["%s"] * len(SIGHTING_FIELDS))
        sql = f"INSERT INTO sightings ({cols}) VALUES ({ph}) ON CONFLICT DO NOTHING"
        inserted = 0
        async with self.pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    for r in rows:
                        await cur.execute(sql, [r[f] for f in SIGHTING_FIELDS])
                        inserted += cur.rowcount
        return inserted

    async def insert_scan_stats(self, rows: list[dict]) -> None:
        if not rows:
            return
        async with self.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.executemany(
                    "INSERT INTO scan_stats (ts, log_slug, entries, names, matches, parse_errors, lag_seconds) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    [(r["ts"], r["log_slug"], r["entries"], r["names"], r["matches"], r.get("parse_errors", 0), r.get("lag_seconds")) for r in rows],
                )

    async def get_cursor(self, log_slug: str) -> int | None:
        rows = await self._fetch("SELECT next_index FROM log_cursors WHERE log_slug = %s", (log_slug,))
        return rows[0]["next_index"] if rows else None

    async def set_cursor(self, log_slug: str, next_index: int, tree_size: int, url: str, kind: str) -> None:
        async with self.pool.connection() as conn:
            await conn.execute(
                """INSERT INTO log_cursors (log_slug, url, kind, next_index, tree_size, updated_at)
                   VALUES (%s, %s, %s, %s, %s, now())
                   ON CONFLICT (log_slug) DO UPDATE SET next_index = EXCLUDED.next_index,
                   tree_size = EXCLUDED.tree_size, url = EXCLUDED.url, kind = EXCLUDED.kind, updated_at = now()""",
                (log_slug, url, kind, next_index, tree_size),
            )

    # -- reads ----------------------------------------------------------------
    async def recent(self, *, limit=50, brand=None, min_score=0, hours=None, before_id=None) -> list[dict]:
        where, params = ["score >= %s"], [min_score]
        if brand:
            where.append("brand_id = %s")
            params.append(brand)
        if hours:
            where.append("issued_at > now() - make_interval(secs => %s)")
            params.append(float(hours) * 3600)
        if before_id:
            where.append("id < %s")
            params.append(before_id)
        params.append(min(int(limit), 500))
        return await self._fetch(f"SELECT {COLUMNS} FROM sightings WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT %s", params)

    async def after(self, after_id: int, limit: int = 100) -> list[dict]:
        return await self._fetch(f"SELECT {COLUMNS} FROM sightings WHERE id > %s ORDER BY id ASC LIMIT %s", (after_id, limit))

    async def max_id(self) -> int:
        rows = await self._fetch("SELECT coalesce(max(id), 0) AS m FROM sightings")
        return int(rows[0]["m"])

    async def hourly(self, *, hours=48, brand=None) -> list[dict]:
        sql = "SELECT bucket, brand_id, severity, sightings, max_score FROM sightings_hourly WHERE bucket > now() - make_interval(hours => %s)"
        params: list = [int(hours)]
        if brand:
            sql += " AND brand_id = %s"
            params.append(brand)
        return await self._fetch(sql + " ORDER BY bucket", params)

    async def brand_summary(self, *, hours=24 * 7) -> list[dict]:
        return await self._fetch(
            """SELECT brand_id, count(*) AS sightings, count(DISTINCT registrable) AS domains,
                      max(score) AS max_score, max(issued_at) AS last_seen,
                      count(*) FILTER (WHERE severity IN ('critical','high')) AS high
               FROM sightings WHERE issued_at > now() - make_interval(hours => %s)
               GROUP BY brand_id ORDER BY high DESC, sightings DESC""",
            (int(hours),),
        )

    async def totals(self, *, hours=24) -> dict:
        # One statement, one round trip: matters when the database is an ocean away.
        r = (await self._fetch(
            """SELECT s.sightings, s.domains, s.brands, s.critical, c.entries, c.names, a.n AS all_time
               FROM (SELECT count(*) AS sightings, count(DISTINCT registrable) AS domains,
                            count(DISTINCT brand_id) AS brands,
                            count(*) FILTER (WHERE severity = 'critical') AS critical
                     FROM sightings WHERE issued_at > now() - make_interval(hours => %s)) s,
                    (SELECT coalesce(sum(entries),0) AS entries, coalesce(sum(names),0) AS names
                     FROM scan_stats_minutely WHERE bucket > now() - make_interval(hours => %s)) c,
                    (SELECT count(*) AS n FROM sightings) a""",
            (int(hours), int(hours)),
        ))[0]
        return {"sightings": r["sightings"], "domains": r["domains"], "brands": r["brands"], "critical": r["critical"],
                "entries": int(r["entries"]), "names": int(r["names"]), "all_time": r["all_time"],
                "hours": hours, "timescale": self.timescale, "backend": "timescaledb" if self.timescale else "postgres"}

    async def scan_rate(self, *, minutes=60) -> list[dict]:
        return await self._fetch(
            "SELECT bucket, entries, names, matches FROM scan_stats_minutely WHERE bucket > now() - make_interval(mins => %s) ORDER BY bucket",
            (int(minutes),),
        )

    async def domain_history(self, registrable: str) -> list[dict]:
        return await self._fetch(f"SELECT {COLUMNS} FROM sightings WHERE registrable = %s ORDER BY issued_at DESC LIMIT 200", (registrable.lower(),))

    async def cursors(self) -> list[dict]:
        rows = await self._fetch("SELECT log_slug, url, kind, next_index, tree_size, updated_at FROM log_cursors ORDER BY log_slug")
        for r in rows:
            r["updated_at"] = iso(r["updated_at"])
        return rows

    async def log_rates(self, *, minutes: int = 2) -> list[dict]:
        return await self._fetch(
            """SELECT log_slug, sum(entries)::bigint AS entries,
                      (array_agg(lag_seconds ORDER BY ts DESC))[1] AS lag_seconds
               FROM scan_stats WHERE ts > now() - make_interval(mins => %s) GROUP BY log_slug""",
            (int(minutes),),
        )
