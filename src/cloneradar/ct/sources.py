"""CT log discovery and HTTP clients for both log protocols.

Discovery reads Chrome's log list (v3). A certificate is written to logs whose
"temporal interval" contains its expiry date, so to see certificates issued *now*
we follow every usable log whose interval overlaps [now, now + max certificate
lifetime]. Public TLS certificates are capped at 200 days since March 2026.

Static CT (tiled) logs: GET <monitoring>/checkpoint, then <monitoring>/tile/data/<N>
for 256-entry data tiles (or <N>.p/<W> for the partial tile at the end).
RFC 6962 logs: GET <url>ct/v1/get-sth and <url>ct/v1/get-entries?start=&end=.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import random
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx

from .. import __version__

log = logging.getLogger(__name__)

LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
USER_AGENT = f"clone-radar/{__version__} (+https://github.com/; lookalike-domain monitor)"
TILE_WIDTH = 256
MAX_CERT_LIFETIME = timedelta(days=200)


@dataclass(slots=True)
class LogInfo:
    slug: str  # stable short id, e.g. "letsencrypt-sycamore2027h1"
    description: str
    operator: str
    kind: str  # "tiled" | "rfc6962"
    url: str  # monitoring prefix (tiled) or API base (rfc6962), always ending in "/"
    start: datetime | None
    end: datetime | None
    state: str

    def to_dict(self) -> dict:
        return {
            "slug": self.slug, "description": self.description, "operator": self.operator, "kind": self.kind,
            "url": self.url, "state": self.state,
            "interval": [self.start.isoformat() if self.start else None, self.end.isoformat() if self.end else None],
        }


def _slug(operator: str, description: str) -> str:
    op = re.sub(r"[^a-z0-9]+", "", operator.lower()) if operator else "log"
    op = {"ipngnetworks": "ipng"}.get(op, op)
    name = description
    if description.lower().startswith(operator.lower()):
        name = description[len(operator):]
    name = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return f"{op}-{name}" if name else op


def _parse_time(s: str | None) -> datetime | None:
    if not s:
        return None
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _with_slash(u: str) -> str:
    return u if u.endswith("/") else u + "/"


def parse_log_list(data: dict) -> list[LogInfo]:
    out: list[LogInfo] = []
    for op in data.get("operators", []):
        opname = op.get("name", "")
        for key, kind in (("logs", "rfc6962"), ("tiled_logs", "tiled")):
            for lg in op.get(key, []):
                state = next(iter(lg.get("state", {}) or {"unknown": {}}))
                ti = lg.get("temporal_interval") or {}
                url = lg.get("monitoring_url") if kind == "tiled" else lg.get("url")
                if not url:
                    continue
                desc = lg.get("description", "")
                out.append(LogInfo(
                    slug=_slug(opname, desc), description=desc, operator=opname, kind=kind,
                    url=_with_slash(url), start=_parse_time(ti.get("start_inclusive")),
                    end=_parse_time(ti.get("end_exclusive")), state=state,
                ))
    return out


def select_current_logs(logs: list[LogInfo], now: datetime | None = None,
                        states: tuple[str, ...] = ("usable", "qualified")) -> list[LogInfo]:
    """Logs that receive certificates being issued right now."""
    now = now or datetime.now(timezone.utc)
    horizon = now + MAX_CERT_LIFETIME
    chosen = []
    for lg in logs:
        if lg.state not in states:
            continue
        if lg.start and lg.start > horizon:
            continue
        if lg.end and lg.end <= now:
            continue
        chosen.append(lg)
    return chosen


async def fetch_log_list(client: httpx.AsyncClient) -> list[LogInfo]:
    r = await client.get(LOG_LIST_URL)
    r.raise_for_status()
    return parse_log_list(r.json())


def make_client(timeout: float = 30.0) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout, connect=10.0),
        headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"},
        # enough keep-alive connections for every log's in-flight requests, so TLS sessions are
        # reused instead of re-handshaking (handshakes run on the event loop)
        limits=httpx.Limits(max_connections=256, max_keepalive_connections=256, keepalive_expiry=60),
        http2=False,
        follow_redirects=True,
    )


class LogHTTPError(RuntimeError):
    pass


class TileNotReady(LogHTTPError):
    """A tile the checkpoint already covers is still 404. Some logs publish the checkpoint
    before their storage or CDN serves every tile under it (seen on TrustAsia for over a
    minute). The log is fine; the caller should wait and try again, not back off."""


async def _get(client: httpx.AsyncClient, url: str, *, retries: int = 5, retry_404: int = 0) -> httpx.Response:
    """GET with exponential backoff and jitter on network errors, 429 and 5xx. Honors Retry-After.

    retry_404: extra attempts on 404, for tiles a checkpoint already advertises but whose
    storage or CDN has not caught up yet (seen on real logs; it clears within seconds).
    """
    delay = 1.0
    tolerate_404 = retry_404 > 0
    for attempt in range(retries + 1):
        try:
            r = await client.get(url)
        except (httpx.TransportError, httpx.TimeoutException) as exc:
            if attempt == retries:
                raise LogHTTPError(f"{url}: {exc!r}") from exc
        else:
            if r.status_code == 200:
                return r
            if r.status_code == 404 and retry_404 > 0 and attempt < retries:
                retry_404 -= 1
            elif r.status_code == 404 and tolerate_404:
                raise TileNotReady(f"{url}: HTTP 404")
            elif r.status_code not in (429, 500, 502, 503, 504) or attempt == retries:
                raise LogHTTPError(f"{url}: HTTP {r.status_code}")
            ra = r.headers.get("retry-after")
            if ra and ra.isdigit():
                delay = max(delay, min(float(ra), 60.0))
        await asyncio.sleep(delay + random.uniform(0, delay / 2))
        delay = min(delay * 2, 30.0)
    raise LogHTTPError(url)  # unreachable


def tile_path(n: int) -> str:
    """static-ct-api tile index encoding: 1234067 -> x001/x234/067."""
    parts = []
    while True:
        parts.append(n % 1000)
        n //= 1000
        if n == 0:
            break
    parts.reverse()
    return "/".join([f"x{p:03d}" for p in parts[:-1]] + [f"{parts[-1]:03d}"])


class TiledLogClient:
    kind = "tiled"

    def __init__(self, client: httpx.AsyncClient, info: LogInfo):
        self.client = client
        self.info = info

    async def tree_size(self) -> int:
        r = await _get(self.client, self.info.url + "checkpoint")
        lines = r.text.split("\n")
        if len(lines) < 3:
            raise LogHTTPError(f"{self.info.slug}: malformed checkpoint")
        return int(lines[1])

    async def fetch_tile(self, tile_index: int, width: int = TILE_WIDTH) -> bytes:
        path = tile_path(tile_index)
        if width < TILE_WIDTH:
            path += f".p/{width}"
        r = await _get(self.client, f"{self.info.url}tile/data/{path}", retry_404=3)
        return r.content


class RFC6962LogClient:
    kind = "rfc6962"

    # Measured on a real log: 128 entries took 2.3 s, 256 took 17 s. Smaller pages with more
    # in flight keep up far better than big ones.
    def __init__(self, client: httpx.AsyncClient, info: LogInfo, batch: int = 128):
        self.client = client
        self.info = info
        self.batch = batch  # learned downwards when a log returns fewer entries than asked

    async def tree_size(self) -> int:
        r = await _get(self.client, self.info.url + "ct/v1/get-sth")
        return int(r.json()["tree_size"])

    async def get_entries(self, start: int, end_inclusive: int) -> list[bytes]:
        """Fetch [start, end_inclusive], following up when a log returns short pages."""
        out: list[bytes] = []
        cur = start
        while cur <= end_inclusive:
            r = await _get(self.client, f"{self.info.url}ct/v1/get-entries?start={cur}&end={end_inclusive}")
            entries = r.json().get("entries", [])
            if not entries:
                raise LogHTTPError(f"{self.info.slug}: empty get-entries page at {cur}")
            for e in entries:
                out.append(base64.b64decode(e["leaf_input"]))
            got = len(entries)
            if got < end_inclusive - cur + 1 and got < self.batch:
                self.batch = got  # this log's page cap
            cur += got
        return out


def client_for(http: httpx.AsyncClient, info: LogInfo):
    return TiledLogClient(http, info) if info.kind == "tiled" else RFC6962LogClient(http, info)
