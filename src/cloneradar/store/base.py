"""Storage interface shared by the Postgres/TimescaleDB and SQLite backends.

Rows are plain dicts so the web API, MCP server and CLI can pass them straight to JSON.
"""

from __future__ import annotations

import abc
from datetime import datetime


SIGHTING_FIELDS = (
    "issued_at", "logged_at", "hostname", "unicode_hostname", "registrable", "brand_id", "keyword",
    "score", "severity", "techniques", "reasons", "lures", "is_idn", "is_precert", "issuer",
    "not_after", "serial", "cert_key", "san_count", "other_names", "log_slug", "log_index",
)


class Store(abc.ABC):
    """Async storage API. Every method is safe to call from the event loop."""

    kind: str = "abstract"
    timescale: bool = False

    @abc.abstractmethod
    async def init(self) -> None: ...

    @abc.abstractmethod
    async def close(self) -> None: ...

    # -- writes ---------------------------------------------------------------
    @abc.abstractmethod
    async def insert_sightings(self, rows: list[dict]) -> int:
        """Insert sightings, skipping duplicates (same cert, brand and hostname). Returns rows inserted."""

    @abc.abstractmethod
    async def insert_scan_stats(self, rows: list[dict]) -> None:
        """rows: {ts, log_slug, entries, names, matches, parse_errors, lag_seconds}"""

    @abc.abstractmethod
    async def get_cursor(self, log_slug: str) -> int | None: ...

    @abc.abstractmethod
    async def set_cursor(self, log_slug: str, next_index: int, tree_size: int, url: str, kind: str) -> None: ...

    # -- reads ----------------------------------------------------------------
    @abc.abstractmethod
    async def recent(self, *, limit: int = 50, brand: str | None = None, min_score: int = 0,
                     hours: float | None = None, before_id: int | None = None) -> list[dict]: ...

    @abc.abstractmethod
    async def after(self, after_id: int, limit: int = 100) -> list[dict]:
        """Sightings with id > after_id, oldest first (the live feed)."""

    @abc.abstractmethod
    async def max_id(self) -> int: ...

    @abc.abstractmethod
    async def hourly(self, *, hours: int = 48, brand: str | None = None) -> list[dict]:
        """[{bucket, brand_id, severity, sightings, max_score}] from the hourly rollup."""

    @abc.abstractmethod
    async def brand_summary(self, *, hours: int = 24 * 7) -> list[dict]: ...

    @abc.abstractmethod
    async def totals(self, *, hours: int = 24) -> dict: ...

    @abc.abstractmethod
    async def scan_rate(self, *, minutes: int = 60) -> list[dict]:
        """[{bucket, entries, names, matches}] per minute, for the throughput sparkline."""

    @abc.abstractmethod
    async def domain_history(self, registrable: str) -> list[dict]: ...

    @abc.abstractmethod
    async def cursors(self) -> list[dict]: ...

    @abc.abstractmethod
    async def log_rates(self, *, minutes: int = 2) -> list[dict]:
        """[{log_slug, entries, lag_seconds}] over the last few minutes: watcher health as seen from the database."""


def open_store(dsn: str) -> Store:
    """postgresql://... -> Postgres (TimescaleDB features when the extension exists); sqlite:///path -> SQLite."""
    if dsn.startswith(("postgres://", "postgresql://")):
        from .postgres import PostgresStore

        return PostgresStore(dsn)
    if dsn.startswith("sqlite:///") or dsn == "sqlite://:memory:":
        from .sqlite import SQLiteStore

        path = ":memory:" if dsn.endswith(":memory:") else dsn[len("sqlite:///"):]
        return SQLiteStore(path)
    raise ValueError("database URL must start with postgresql:// or sqlite:///")


def iso(dt: datetime | str | None) -> str | None:
    if dt is None:
        return None
    if isinstance(dt, str):
        return dt
    return dt.isoformat().replace("+00:00", "Z")
