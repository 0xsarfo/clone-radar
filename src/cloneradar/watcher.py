"""Follow many CT logs at once and write lookalike sightings to the store.

Per log:
  * the position is stored in log_cursors after each in-order batch, so a restart
    resumes exactly where it stopped (no gaps, no double counting);
  * several tiles / get-entries pages are fetched concurrently, but results are
    committed strictly in log order;
  * parsing and detection run in a process pool so the event loop stays free;
  * on errors the log backs off (exponential, capped) without affecting other logs;
  * if a log falls further behind than max_lag entries (e.g. after a long outage),
    the watcher jumps to the tip and records how much it skipped. A radar is about now.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from collections import OrderedDict, deque
from concurrent.futures import Executor, ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import partial

import httpx

from . import pipeline
from .ct.sources import TILE_WIDTH, LogHTTPError, LogInfo, TileNotReady, client_for, fetch_log_list, make_client, select_current_logs
from .store.base import Store

log = logging.getLogger(__name__)

PROFILES = ("full", "balanced", "lite")


@dataclass(slots=True)
class WatchConfig:
    watchlist_path: str
    min_score: int = 55
    workers: int = max(1, (os.cpu_count() or 2) - 1)  # 0 = parse in-process (tests, tiny runs)
    profile: str = "full"
    only_logs: list[str] | None = None  # slugs (substring match)
    max_logs: int | None = None
    backfill: int = 0  # entries before the tip to start from on a log's first run
    concurrency: int = 6  # in-flight tile fetches per tiled log
    rfc_concurrency: int = 16  # in-flight get-entries pages per RFC 6962 log (they are slow per request)
    poll_interval: float = 4.0
    partial_after: float = 20.0  # fetch the partial last tile after this long without progress
    max_lag: int = 3_000_000
    stats_interval: float = 10.0
    stop_after: float | None = None  # seconds; for demos and tests
    stop_after_entries: int | None = None  # per log; for replay/tests


@dataclass(slots=True)
class LogState:
    info: LogInfo
    tree_size: int = 0
    cursor: int = 0
    entries: int = 0
    names: int = 0
    matches: int = 0
    parse_errors: int = 0
    skipped: int = 0
    last_ts_ms: int = 0
    last_advance: float = field(default_factory=time.monotonic)
    rate: float = 0.0  # entries/s over the last ~30 s
    samples: deque = field(default_factory=lambda: deque(maxlen=64))  # (monotonic time, cursor)
    status: str = "starting"
    error: str | None = None
    started_entries: int = 0
    # counters since the last stats flush
    d_entries: int = 0
    d_names: int = 0
    d_matches: int = 0
    d_errors: int = 0

    def to_dict(self) -> dict:
        lag = None
        if self.last_ts_ms:
            lag = max(0.0, time.time() - self.last_ts_ms / 1000)
        return {
            "slug": self.info.slug, "operator": self.info.operator, "kind": self.info.kind,
            "tree_size": self.tree_size, "cursor": self.cursor, "behind": max(0, self.tree_size - self.cursor),
            "entries": self.entries, "names": self.names, "matches": self.matches, "parse_errors": self.parse_errors,
            "skipped": self.skipped, "rate": round(self.rate, 1), "lag_seconds": None if lag is None else round(lag, 1),
            "status": self.status, "error": self.error,
        }


class _LRU:
    def __init__(self, size: int):
        self.size = size
        self.d: OrderedDict = OrderedDict()

    def seen(self, key) -> bool:
        if key in self.d:
            self.d.move_to_end(key)
            return True
        self.d[key] = None
        if len(self.d) > self.size:
            self.d.popitem(last=False)
        return False


class Watcher:
    def __init__(self, store: Store, cfg: WatchConfig, logs: list[LogInfo] | None = None):
        self.store = store
        self.cfg = cfg
        self._logs = logs
        self.states: dict[str, LogState] = {}
        self.started_at = time.time()
        self._dedupe = _LRU(300_000)
        self._stop = asyncio.Event()
        self._executor: Executor | None = None
        self._http: httpx.AsyncClient | None = None
        self.listeners: list[asyncio.Queue] = []

    # ------------------------------------------------------------------ setup

    async def resolve_logs(self, http: httpx.AsyncClient) -> list[LogInfo]:
        if self._logs is not None:
            return self._logs
        logs = select_current_logs(await fetch_log_list(http))
        if self.cfg.only_logs:
            want = [w.lower() for w in self.cfg.only_logs]
            logs = [lg for lg in logs if any(w in lg.slug for w in want)]
        if self.cfg.profile == "lite":
            logs = lite_selection(logs)
        elif self.cfg.profile == "balanced":
            logs = balanced_selection(logs)
        if self.cfg.max_logs:
            logs = logs[: self.cfg.max_logs]
        return logs

    def stop(self) -> None:
        self._stop.set()

    async def run(self) -> None:
        self._http = make_client()
        try:
            logs = await self.resolve_logs(self._http)
            if not logs:
                raise RuntimeError("no CT logs selected")
            log.info("following %d logs: %s", len(logs), ", ".join(lg.slug for lg in logs))
            if self.cfg.workers > 0:
                self._executor = ProcessPoolExecutor(
                    max_workers=self.cfg.workers, initializer=pipeline.init_worker,
                    initargs=(self.cfg.watchlist_path, self.cfg.min_score),
                )
                # Start every worker now, off the event loop: spawning lazily on first use runs
                # process start-up inside loop callbacks and stalls everything else for ~0.5 s.
                await asyncio.gather(*(asyncio.get_running_loop().run_in_executor(self._executor, _warm) for _ in range(self.cfg.workers)))
            else:
                pipeline.init_worker(self.cfg.watchlist_path, self.cfg.min_score)
            tasks = [asyncio.create_task(self._follow(lg), name=f"follow:{lg.slug}") for lg in logs]
            tasks.append(asyncio.create_task(self._flush_stats_loop(), name="stats"))
            if self.cfg.stop_after:
                tasks.append(asyncio.create_task(self._stop_later(self.cfg.stop_after)))
            await self._stop.wait()
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await self._flush_stats()
        finally:
            await self._shutdown_executor()
            await self._http.aclose()

    async def _shutdown_executor(self) -> None:
        """Stop the worker processes without hanging: wait (off the loop) up to 10 s, then
        terminate. shutdown(wait=False) with queued work can deadlock at interpreter exit."""
        ex, self._executor = self._executor, None
        if ex is None:
            return
        procs = list((getattr(ex, "_processes", None) or {}).values())
        try:
            await asyncio.wait_for(asyncio.to_thread(ex.shutdown, wait=True, cancel_futures=True), timeout=10)
        except (asyncio.TimeoutError, Exception):
            log.warning("worker pool did not stop in time; terminating workers")
            for p in procs:
                if p.is_alive():
                    p.terminate()

    async def _stop_later(self, seconds: float) -> None:
        await asyncio.sleep(seconds)
        self.stop()

    # ------------------------------------------------------------------ per log

    async def _follow(self, info: LogInfo) -> None:
        assert self._http is not None
        st = LogState(info=info)
        self.states[info.slug] = st
        client = client_for(self._http, info)
        backoff = 5.0
        not_ready_since: float | None = None
        while not self._stop.is_set():
            try:
                st.tree_size = await client.tree_size()
                if st.status == "starting":
                    saved = await self.store.get_cursor(info.slug)
                    st.cursor = saved if saved is not None else max(0, st.tree_size - self.cfg.backfill)
                    st.started_entries = st.cursor
                    st.status = "ok"
                behind = st.tree_size - st.cursor
                if behind > self.cfg.max_lag:
                    jump_to = st.tree_size - self.cfg.backfill
                    log.warning("%s is %d entries behind; skipping to the tip", info.slug, behind)
                    st.skipped += jump_to - st.cursor
                    st.cursor = jump_to
                progressed = await self._catch_up(client, st)
                st.status, st.error = "ok", None
                backoff = 5.0
                not_ready_since = None
                if self.cfg.stop_after_entries and st.cursor - st.started_entries >= self.cfg.stop_after_entries:
                    st.status = "done"
                    if all(s.status == "done" for s in self.states.values()):
                        self.stop()
                    return
                if not progressed:
                    await self._sleep(self.cfg.poll_interval)
            except asyncio.CancelledError:
                raise
            except TileNotReady as exc:
                # The log is ahead of its own tile storage. Keep what was committed, wait a poll
                # interval and plan again from the cursor; only warn if it lasts.
                now = time.monotonic()
                not_ready_since = not_ready_since or now
                waited = now - not_ready_since
                st.status, st.error = "waiting", str(exc)[:300]
                (log.warning if waited >= 300 else log.debug)(
                    "%s: tile not served yet for %.0fs: %s", info.slug, waited, st.error)
                await self._sleep(self.cfg.poll_interval)
            except Exception as exc:  # network trouble, a log in a bad state, a DB hiccup
                st.status, st.error = "backoff", str(exc)[:300]
                log.warning("%s: %s (retry in %.0fs)", info.slug, st.error, backoff)
                await self._sleep(backoff)
                backoff = min(backoff * 2, 300.0)

    async def _sleep(self, seconds: float) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=seconds)
        except asyncio.TimeoutError:
            pass

    def _plan(self, st: LogState, client) -> list[tuple]:
        """Batches to fetch next, in order. Bounded so the cursor is saved regularly."""
        size, cur = st.tree_size, st.cursor
        if self.cfg.stop_after_entries:
            size = min(size, st.started_entries + self.cfg.stop_after_entries)
        jobs: list[tuple] = []
        limit = self._concurrency(st) * 4
        allow_partial = (time.monotonic() - st.last_advance) >= self.cfg.partial_after or bool(self.cfg.stop_after_entries)
        if st.info.kind == "tiled":
            t = cur // TILE_WIDTH
            while len(jobs) < limit:
                start = t * TILE_WIDTH
                if start >= size:
                    break
                width = min(TILE_WIDTH, size - start)
                if width < TILE_WIDTH and not allow_partial:
                    break
                jobs.append(("tile", t, width, max(cur, start)))
                t += 1
        else:
            b = client.batch
            s = cur
            while len(jobs) < limit and s < size:
                e = min(s + b, size)
                if e - s < b and not allow_partial and jobs:
                    break
                jobs.append(("range", s, e - 1))
                s = e
        return jobs

    def _concurrency(self, st: LogState) -> int:
        return self.cfg.concurrency if st.info.kind == "tiled" else self.cfg.rfc_concurrency

    async def _run_job(self, client, st: LogState, job: tuple) -> pipeline.BatchResult:
        loop = asyncio.get_running_loop()
        slug = st.info.slug
        if job[0] == "tile":
            _, t, width, skip_before = job
            data = await client.fetch_tile(t, width)
            fn = partial(pipeline.process_tile, data, t * TILE_WIDTH, skip_before, slug)
        else:
            _, s, e = job
            leaves = await client.get_entries(s, e)
            fn = partial(pipeline.process_leaves, leaves, s, slug)
        if self._executor is None:
            return fn()
        return await loop.run_in_executor(self._executor, fn)

    async def _catch_up(self, client, st: LogState) -> bool:
        progressed = False
        while not self._stop.is_set():
            jobs = self._plan(st, client)
            if not jobs:
                return progressed
            pending: deque[asyncio.Task] = deque()
            it = iter(jobs)
            try:
                for job in it:
                    pending.append(asyncio.create_task(self._run_job(client, st, job)))
                    if len(pending) >= self._concurrency(st):
                        await self._commit(st, await pending.popleft())
                        progressed = True
                while pending:
                    await self._commit(st, await pending.popleft())
                    progressed = True
            finally:
                for t in pending:
                    t.cancel()
            await self.store.set_cursor(st.info.slug, st.cursor, st.tree_size, st.info.url, st.info.kind)
            if self.cfg.stop_after_entries and st.cursor - st.started_entries >= self.cfg.stop_after_entries:
                return progressed
            # refresh the tree size before planning more, so we follow the log's growth
            st.tree_size = await client.tree_size()
        return progressed

    async def _commit(self, st: LogState, res: pipeline.BatchResult) -> None:
        if res.next_index <= st.cursor:
            return
        fresh = []
        for s in res.sightings:
            if not self._dedupe.seen((s["cert_key"], s["brand_id"], s["hostname"])):
                fresh.append(s)
        if fresh:
            inserted = await self.store.insert_sightings(fresh)
            st.matches += inserted
            st.d_matches += inserted
            if inserted:
                for q in self.listeners:
                    q.put_nowait(len(fresh))
                for s in fresh:
                    log.info("[%s %d] %s -> %s (%s)", s["severity"].upper(), s["score"], s["hostname"], s["brand_id"], ",".join(s["techniques"]))
        now = time.monotonic()
        st.cursor = res.next_index
        st.samples.append((now, st.cursor))
        while len(st.samples) > 2 and now - st.samples[0][0] > 30:
            st.samples.popleft()
        t0, c0 = st.samples[0]
        st.rate = (st.cursor - c0) / (now - t0) if now - t0 >= 1 else st.rate
        st.last_advance = now
        st.entries += res.entries
        st.names += res.names
        st.parse_errors += res.parse_errors
        st.d_entries += res.entries
        st.d_names += res.names
        st.d_errors += res.parse_errors
        if res.last_timestamp_ms:
            st.last_ts_ms = res.last_timestamp_ms

    # ------------------------------------------------------------------ stats

    async def _flush_stats_loop(self) -> None:
        while True:
            await asyncio.sleep(self.cfg.stats_interval)
            try:
                await self._flush_stats()
            except Exception as exc:
                log.warning("stats flush failed: %s", exc)

    async def _flush_stats(self) -> None:
        now = datetime.now(timezone.utc)
        rows = []
        for st in self.states.values():
            if not (st.d_entries or st.d_matches or st.d_errors):
                continue
            lag = max(0.0, time.time() - st.last_ts_ms / 1000) if st.last_ts_ms else None
            rows.append({"ts": now, "log_slug": st.info.slug, "entries": st.d_entries, "names": st.d_names,
                         "matches": st.d_matches, "parse_errors": st.d_errors, "lag_seconds": lag})
            st.d_entries = st.d_names = st.d_matches = st.d_errors = 0
        await self.store.insert_scan_stats(rows)

    def status(self) -> dict:
        logs = [s.to_dict() for s in self.states.values()]
        return {
            "running_for": round(time.time() - self.started_at),
            "logs": sorted(logs, key=lambda x: -x["rate"]),
            "entries": sum(x["entries"] for x in logs),
            "rate": round(sum(x["rate"] for x in logs), 1),
            "workers": self.cfg.workers,
        }


def _warm() -> int:
    return os.getpid()


def _main_shard_per_operator(logs: list[LogInfo], now: datetime | None = None) -> dict[str, LogInfo]:
    """Per operator, one log from the shard where most new certificates land: the one whose
    interval covers ~90 days from now (the most common certificate lifetime)."""
    now = now or datetime.now(timezone.utc)
    target = now + timedelta(days=90)
    by_op: dict[str, list[LogInfo]] = {}
    for lg in logs:
        if (lg.start is None or lg.start <= target) and (lg.end is None or lg.end > target):
            by_op.setdefault(lg.operator, []).append(lg)
    # Prefer tiled logs: tiles are static files served from a CDN, cheaper for everyone than get-entries.
    return {op: sorted(v, key=lambda x: (x.kind != "tiled", x.slug))[0] for op, v in sorted(by_op.items())}


def balanced_selection(logs: list[LogInfo], now: datetime | None = None) -> list[LogInfo]:
    """One log per operator. Browsers require SCTs from at least two operators, so this
    sees most certificates at roughly a third of the bandwidth of `full`."""
    return list(_main_shard_per_operator(logs, now).values())


def lite_selection(logs: list[LogInfo], now: datetime | None = None) -> list[LogInfo]:
    """Laptop-friendly: one Let's Encrypt log and one Google log (~450 entries/s, ~0.7 MB/s)."""
    picked = _main_shard_per_operator(logs, now)
    return [lg for op, lg in picked.items() if op in ("Let's Encrypt", "Google")]


__all__ = ["Watcher", "WatchConfig", "LogState", "lite_selection", "balanced_selection", "LogHTTPError"]
