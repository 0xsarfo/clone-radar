"""clone-radar command line.

  cloneradar check DOMAIN...          score names against the watchlist (no network)
  cloneradar logs                     list the CT logs that receive today's certificates
  cloneradar watch                    follow the logs and record lookalikes
  cloneradar serve                    dashboard + JSON API + live feed
  cloneradar run                      watch and serve in one process (simplest deploy)
  cloneradar mcp                      MCP server so AI agents can query the radar
  cloneradar init-db                  create tables (and hypertables/aggregates on TimescaleDB)
  cloneradar update-psl               refresh the vendored Public Suffix List

Configuration comes from flags or environment variables:
  CLONERADAR_DB          database URL (default sqlite:///clone-radar.db)
  CLONERADAR_WATCHLIST   watchlist YAML (default ./watchlist.yaml)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import sys
from pathlib import Path

from . import __version__

DEFAULT_DB = "sqlite:///clone-radar.db"


def load_dotenv(path: str | Path = ".env") -> None:
    """Read KEY=VALUE lines from ./.env into the environment. Variables already set win,
    so a shell export or a container's env always overrides the file. No values are logged."""
    f = Path(path)
    if not f.is_file():
        return
    for line in f.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip().removeprefix("export ").strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


def _env(name: str, default: str) -> str:
    return os.environ.get(name) or default


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--db", default=_env("CLONERADAR_DB", DEFAULT_DB), help="database URL (postgresql://... or sqlite:///file.db)")
    p.add_argument("--watchlist", default=_env("CLONERADAR_WATCHLIST", "watchlist.yaml"), help="watchlist YAML")
    p.add_argument("-v", "--verbose", action="store_true")


def _watch_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--profile", choices=["full", "balanced", "lite"], default=_env("CLONERADAR_PROFILE", "balanced"),
                   help="full: every log receiving today's certificates (~5 MB/s); balanced: one log per operator (default); "
                        "lite: one Let's Encrypt + one Google log (laptops, ~0.7 MB/s)")
    p.add_argument("--logs", default=os.environ.get("CLONERADAR_LOGS"), help="comma-separated log slugs to follow (substring match)")
    p.add_argument("--max-logs", type=int, default=None)
    p.add_argument("--workers", type=int, default=int(_env("CLONERADAR_WORKERS", str(max(1, (os.cpu_count() or 2) - 1)))),
                   help="parser processes (0 = in-process)")
    p.add_argument("--min-score", type=int, default=int(_env("CLONERADAR_MIN_SCORE", "55")))
    p.add_argument("--backfill", type=int, default=0, help="on a log's first run, start this many entries before the tip")
    p.add_argument("--concurrency", type=int, default=6, help="in-flight fetches per log")
    p.add_argument("--stop-after", type=float, default=None, help="stop after N seconds")


def _logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)


def _check_watchlist(path: str) -> None:
    if not Path(path).is_file():
        sys.exit(f"watchlist not found: {path} (pass --watchlist or set CLONERADAR_WATCHLIST)")


# ---------------------------------------------------------------------- commands

def cmd_check(a) -> int:
    from .detect.engine import Engine
    from .detect.watchlist import load_watchlist

    _check_watchlist(a.watchlist)
    eng = Engine(load_watchlist(a.watchlist), min_score=a.min_score)
    names = a.domains or [ln.strip() for ln in sys.stdin if ln.strip()]
    found = 0
    for name in names:
        ms = eng.analyze(name)
        if a.json:
            print(json.dumps({"domain": name, "matches": [m.to_dict() for m in ms]}, ensure_ascii=False))
            continue
        if not ms:
            print(f"  -   {name}")
            continue
        found += 1
        for m in ms:
            shown = m.unicode_hostname if m.unicode_hostname != m.hostname else m.hostname
            print(f"{m.score:>3}  {shown}  ->  {m.brand_name}  [{m.severity}; {', '.join(m.techniques)}]")
            for r in m.reasons:
                print(f"       {r}")
    return 0 if a.json or found or not names else 1


def cmd_logs(a) -> int:
    from .ct.sources import client_for, fetch_log_list, make_client, select_current_logs
    from .watcher import balanced_selection, lite_selection

    async def main():
        async with make_client() as http:
            logs = select_current_logs(await fetch_log_list(http))
            if a.profile == "lite":
                logs = lite_selection(logs)
            elif a.profile == "balanced":
                logs = balanced_selection(logs)
            sizes = await asyncio.gather(*(client_for(http, lg).tree_size() for lg in logs), return_exceptions=True)
            if a.rate:
                await asyncio.sleep(a.rate)
                sizes2 = await asyncio.gather(*(client_for(http, lg).tree_size() for lg in logs), return_exceptions=True)
            else:
                sizes2 = sizes
            total = 0.0
            for lg, s1, s2 in zip(logs, sizes, sizes2):
                if isinstance(s1, Exception):
                    print(f"{lg.slug:42s} {lg.kind:8s} ERROR {s1}")
                    continue
                rate = ""
                if a.rate and not isinstance(s2, Exception):
                    r = (s2 - s1) / a.rate
                    total += r
                    rate = f"{r:8.1f}/s"
                end = lg.end.date().isoformat() if lg.end else "?"
                print(f"{lg.slug:42s} {lg.kind:8s} {s1:>14,} {rate}  until {end}")
            if a.rate:
                print(f"{'total':42s} {'':8s} {'':>14} {total:8.1f}/s")

    asyncio.run(main())
    return 0


async def _open_store(db: str):
    from .store import open_store

    store = open_store(db)
    await store.init()
    return store


def cmd_init_db(a) -> int:
    async def main():
        store = await _open_store(a.db)
        print(f"ok: {store.kind}{' + TimescaleDB' if store.timescale else ''}")
        await store.close()

    asyncio.run(main())
    return 0


def _watch_config(a):
    from .watcher import WatchConfig

    return WatchConfig(
        watchlist_path=a.watchlist, min_score=a.min_score, workers=a.workers, profile=a.profile,
        only_logs=[s.strip() for s in a.logs.split(",")] if a.logs else None, max_logs=a.max_logs,
        backfill=a.backfill, concurrency=a.concurrency, stop_after=a.stop_after,
    )


def _install_signals(stop) -> None:
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop)
        except NotImplementedError:  # Windows
            pass


def cmd_watch(a) -> int:
    from .watcher import Watcher

    _check_watchlist(a.watchlist)

    async def main():
        store = await _open_store(a.db)
        w = Watcher(store, _watch_config(a))
        _install_signals(w.stop)
        try:
            await w.run()
        finally:
            st = w.status()
            logging.getLogger("cloneradar").info("stopped: %s entries scanned, %s sightings recorded",
                                                 f"{st['entries']:,}", sum(x["matches"] for x in st["logs"]))
            await store.close()

    asyncio.run(main())
    return 0


def _serve(a, with_watcher: bool) -> int:
    import uvicorn

    from .web.app import create_app

    _check_watchlist(a.watchlist)
    watch_cfg = _watch_config(a) if with_watcher else None
    app = create_app(db=a.db, watchlist_path=a.watchlist, watch_config=watch_cfg)
    uvicorn.run(app, host=a.host, port=a.port, log_level="info" if a.verbose else "warning", proxy_headers=True,
                forwarded_allow_ips="*")
    return 0


def cmd_serve(a) -> int:
    return _serve(a, with_watcher=False)


def cmd_run(a) -> int:
    return _serve(a, with_watcher=True)


def cmd_mcp(a) -> int:
    from .mcp_server import build_server, run_http

    _check_watchlist(a.watchlist)
    server = build_server(db=a.db, watchlist_path=a.watchlist)
    if a.http:
        run_http(server, a.host, a.port)
    else:
        server.run()  # stdio
    return 0


def cmd_update_psl(a) -> int:
    import httpx

    target = Path(__file__).parent / "detect" / "data" / "public_suffix_list.dat"
    r = httpx.get("https://publicsuffix.org/list/public_suffix_list.dat", timeout=30)
    r.raise_for_status()
    if "===BEGIN ICANN DOMAINS===" not in r.text:
        sys.exit("downloaded file does not look like the Public Suffix List")
    target.write_text(r.text, encoding="utf-8")
    print(f"updated {target} ({len(r.text.splitlines())} lines)")
    return 0


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    ap = argparse.ArgumentParser(prog="cloneradar", description="Catch lookalike domains the moment their HTTPS certificate is issued.")
    ap.add_argument("--version", action="version", version=f"clone-radar {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("check", help="score domain names against the watchlist")
    _common(p)
    p.add_argument("domains", nargs="*", help="names to check (or one per line on stdin)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--min-score", type=int, default=0)
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("logs", help="list CT logs that receive today's certificates")
    p.add_argument("--profile", choices=["full", "balanced", "lite"], default="full")
    p.add_argument("--rate", type=float, default=0, help="measure growth over N seconds")
    p.set_defaults(fn=cmd_logs)

    p = sub.add_parser("init-db", help="create the schema")
    _common(p)
    p.set_defaults(fn=cmd_init_db)

    p = sub.add_parser("watch", help="follow CT logs and record lookalikes")
    _common(p)
    _watch_args(p)
    p.set_defaults(fn=cmd_watch)

    for name, fn, helptext in (("serve", cmd_serve, "dashboard and API"), ("run", cmd_run, "watch + dashboard in one process")):
        p = sub.add_parser(name, help=helptext)
        _common(p)
        _watch_args(p)
        p.add_argument("--host", default=_env("HOST", "127.0.0.1"))
        p.add_argument("--port", type=int, default=int(_env("PORT", "8000")))
        p.set_defaults(fn=fn)

    p = sub.add_parser("mcp", help="MCP server for AI agents (stdio by default)")
    _common(p)
    p.add_argument("--http", action="store_true", help="serve streamable HTTP instead of stdio")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.set_defaults(fn=cmd_mcp)

    p = sub.add_parser("update-psl", help="refresh the Public Suffix List")
    p.set_defaults(fn=cmd_update_psl)

    a = ap.parse_args(argv)
    _logging(getattr(a, "verbose", False))
    return a.fn(a) or 0


if __name__ == "__main__":
    sys.exit(main())
