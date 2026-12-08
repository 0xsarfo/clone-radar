"""Dashboard, JSON API and live feed.

  GET /                     dashboard
  GET /api/status           totals, watcher health, log positions
  GET /api/sightings        newest first; ?brand= &min_score= &hours= &limit= &before_id=
  GET /api/hourly           hourly rollup (TimescaleDB continuous aggregate when available)
  GET /api/brands           watchlist with 7-day activity
  GET /api/rate             certificates scanned per minute
  GET /api/check?domain=    score any name against the watchlist, instantly
  GET /api/domain/{name}    every sighting of a registrable domain
  GET /api/stream           server-sent events: new sightings as they are recorded
  GET /healthz
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from importlib import resources
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .. import __version__
from ..detect.engine import Engine
from ..detect.watchlist import load_watchlist
from ..store import open_store

log = logging.getLogger(__name__)

STATIC_DIR = Path(str(resources.files("cloneradar.web").joinpath("static")))

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)


class _RateLimit:
    """Small per-IP token bucket for the endpoints that do work on demand."""

    def __init__(self, per_minute: int):
        self.rate = per_minute / 60.0
        self.cap = float(per_minute)
        self.buckets: dict[str, tuple[float, float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        tokens, last = self.buckets.get(key, (self.cap, now))
        tokens = min(self.cap, tokens + (now - last) * self.rate)
        if tokens < 1:
            self.buckets[key] = (tokens, now)
            return False
        self.buckets[key] = (tokens - 1, now)
        if len(self.buckets) > 10_000:  # forget idle clients
            cutoff = now - 600
            self.buckets = {k: v for k, v in self.buckets.items() if v[1] > cutoff}
        return True


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


RATE_WINDOW_MIN = 2


async def _status_from_db(store, cursors: list[dict], rate_rows: list[dict] | None = None) -> dict | None:
    """Watcher health reconstructed from scan_stats, for `cloneradar serve` running apart from
    `cloneradar watch`. None when no watcher has reported recently."""
    if rate_rows is None:
        rate_rows = await store.log_rates(minutes=RATE_WINDOW_MIN)
    rates = {r["log_slug"]: r for r in rate_rows}
    if not rates:
        return None
    logs = []
    for c in cursors:
        r = rates.get(c["log_slug"])
        if r is None:
            continue
        logs.append({"slug": c["log_slug"], "kind": c["kind"], "rate": round(int(r["entries"]) / (RATE_WINDOW_MIN * 60), 1),
                     "behind": max(0, int(c["tree_size"]) - int(c["next_index"])),
                     "lag_seconds": None if r["lag_seconds"] is None else round(float(r["lag_seconds"]), 1),
                     "status": "ok", "error": None, "entries": int(r["entries"])})
    logs.sort(key=lambda x: -x["rate"])
    return {"logs": logs, "rate": round(sum(x["rate"] for x in logs), 1), "entries": sum(x["entries"] for x in logs),
            "workers": None, "running_for": None, "source": "database"}


def create_app(*, db: str, watchlist_path: str, watch_config=None) -> FastAPI:
    watchlist = load_watchlist(watchlist_path)
    engine = Engine(watchlist, min_score=0)
    check_limit = _RateLimit(per_minute=60)
    stream_clients = {"n": 0}
    MAX_STREAMS = 200

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        store = open_store(db)
        await store.init()
        app.state.store = store
        app.state.watcher = None
        task = None
        if watch_config is not None:
            from ..watcher import Watcher

            w = Watcher(store, watch_config)
            app.state.watcher = w
            task = asyncio.create_task(w.run(), name="watcher")
            task.add_done_callback(lambda t: t.cancelled() or (t.exception() and log.error("watcher stopped: %r", t.exception())))
        try:
            yield
        finally:
            if app.state.watcher is not None:
                app.state.watcher.stop()
            if task is not None:
                try:
                    await asyncio.wait_for(task, timeout=10)
                except (asyncio.TimeoutError, asyncio.CancelledError, Exception):
                    task.cancel()
            await store.close()

    app = FastAPI(title="Clone Radar", version=__version__, lifespan=lifespan, docs_url="/api/docs", redoc_url=None)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.url.path.startswith("/api/") and request.url.path != "/api/docs":
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    # The interactive API docs need inline scripts; give that one page its own policy.
    @app.middleware("http")
    async def docs_csp(request: Request, call_next):
        resp = await call_next(request)
        if request.url.path in ("/api/docs", "/openapi.json"):
            resp.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com"
            )
        return resp

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    async def index():
        return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-cache"})

    @app.get("/healthz", include_in_schema=False)
    async def healthz(request: Request):
        await request.app.state.store.max_id()
        return {"ok": True}

    @app.get("/api/status")
    async def status(request: Request, hours: int = Query(24, ge=1, le=24 * 90)):
        store = request.app.state.store
        w = request.app.state.watcher
        if w is not None:
            totals, cursors = await asyncio.gather(store.totals(hours=hours), store.cursors())
            watcher = w.status()
        else:  # all three in parallel: each is a network round trip to the database
            totals, cursors, rate_rows = await asyncio.gather(
                store.totals(hours=hours), store.cursors(), store.log_rates(minutes=RATE_WINDOW_MIN))
            watcher = await _status_from_db(store, cursors, rate_rows)
        return {
            "version": __version__,
            "totals": totals,
            "watcher": watcher,
            "logs": cursors,
            "brands": len(watchlist.brands),
        }

    @app.get("/api/sightings")
    async def sightings(request: Request, brand: str | None = None, min_score: int = Query(0, ge=0, le=100),
                        hours: float | None = Query(None, gt=0, le=24 * 365), limit: int = Query(50, ge=1, le=500),
                        before_id: int | None = Query(None, ge=1)):
        rows = await request.app.state.store.recent(limit=limit, brand=brand, min_score=min_score, hours=hours, before_id=before_id)
        return {"sightings": [_decorate(r) for r in rows]}

    @app.get("/api/hourly")
    async def hourly(request: Request, hours: int = Query(48, ge=1, le=24 * 90), brand: str | None = None):
        return {"buckets": await request.app.state.store.hourly(hours=hours, brand=brand)}

    @app.get("/api/rate")
    async def rate(request: Request, minutes: int = Query(60, ge=1, le=24 * 60)):
        return {"minutes": await request.app.state.store.scan_rate(minutes=minutes)}

    @app.get("/api/brands")
    async def brands(request: Request, hours: int = Query(24 * 7, ge=1, le=24 * 90)):
        summary = {r["brand_id"]: r for r in await request.app.state.store.brand_summary(hours=hours)}
        out = []
        for b in watchlist.brands:
            s = summary.get(b.id, {})
            out.append({
                "id": b.id, "name": b.name, "sector": b.sector, "country": b.country,
                "official": sorted(b.official), "keywords": [k.word for k in b.keywords],
                "sightings": s.get("sightings", 0), "domains": s.get("domains", 0), "high": s.get("high", 0),
                "max_score": s.get("max_score"), "last_seen": s.get("last_seen"),
            })
        return {"hours": hours, "brands": out}

    @app.get("/api/check")
    async def check(request: Request, domain: str = Query(..., min_length=3, max_length=253)):
        if not check_limit.allow(_client_ip(request)):
            raise HTTPException(429, "too many checks; try again in a minute")
        name = domain.strip().lower()
        for prefix in ("https://", "http://"):
            if name.startswith(prefix):
                name = name[len(prefix):]
        name = name.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0]
        try:
            ascii_name = name.encode("idna").decode("ascii") if not name.isascii() else name
        except UnicodeError:
            raise HTTPException(400, "not a valid domain name")
        matches = engine.analyze(ascii_name)
        history = await request.app.state.store.domain_history(matches[0].registrable) if matches else []
        return {"domain": ascii_name, "matches": [m.to_dict() for m in matches],
                "seen_in_ct": [_decorate(r) for r in history[:20]]}

    @app.get("/api/domain/{registrable}")
    async def domain(request: Request, registrable: str):
        if len(registrable) > 253:
            raise HTTPException(400, "too long")
        rows = await request.app.state.store.domain_history(registrable)
        if not rows:
            raise HTTPException(404, "no sightings for this domain")
        return {"registrable": registrable.lower(), "sightings": [_decorate(r) for r in rows]}

    @app.get("/api/stream")
    async def stream(request: Request, after_id: int | None = Query(None, ge=0)):
        if stream_clients["n"] >= MAX_STREAMS:
            raise HTTPException(503, "too many live viewers; the page will fall back to polling")
        store = request.app.state.store
        last = after_id if after_id is not None else await store.max_id()

        async def gen():
            nonlocal last
            stream_clients["n"] += 1
            try:
                yield "retry: 5000\n\n"
                ticks = 0
                while not await request.is_disconnected():
                    rows = await store.after(last, limit=100)
                    for r in rows:
                        last = r["id"]
                        yield f"id: {r['id']}\nevent: sighting\ndata: {json.dumps(_decorate(r), ensure_ascii=False)}\n\n"
                    ticks += 1
                    if ticks % 8 == 0:
                        w = request.app.state.watcher
                        s = w.status() if w is not None else await _status_from_db(store, await store.cursors())
                        if s is not None:
                            yield f"event: pulse\ndata: {json.dumps({'rate': s['rate'], 'entries': s['entries'], 'logs': len(s['logs'])})}\n\n"
                        else:
                            yield ": keep-alive\n\n"
                    await asyncio.sleep(2.0)
            finally:
                stream_clients["n"] -= 1

        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    @app.exception_handler(ValueError)
    async def bad_value(request: Request, exc: ValueError):
        return JSONResponse({"detail": str(exc)}, status_code=400)

    def _decorate(r: dict) -> dict:
        b = watchlist.by_id(r["brand_id"])
        r = dict(r)
        r["brand_name"] = b.name if b else r["brand_id"]
        r["crtsh"] = f"https://crt.sh/?q={r['registrable']}"
        return r

    return app
