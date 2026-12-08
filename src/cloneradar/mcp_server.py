"""MCP server: lets an AI agent ask the radar questions in plain language.

Tools
  recent_lookalikes   newest sightings, filterable by brand, score and time window
  brand_activity      who is being imitated, how often, and the hourly trend
  check_domain        score any name against the watchlist and show its CT history
  domain_history      every certificate seen for one registrable domain
  radar_status        what the radar has read and which logs it follows
  list_brands         the watchlist

Run it over stdio (Claude Desktop, Claude Code, Cursor...):
  cloneradar mcp --db postgresql://... --watchlist watchlist.yaml
or over HTTP:  cloneradar mcp --http --port 8765

Every answer is read-only and repeats the rule the tool lives by: a match means a
name imitates a brand, not that the site is malicious.
"""

from __future__ import annotations

import asyncio

try:  # mcp >= 2 renamed FastMCP to MCPServer
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _Server  # type: ignore[no-redef]

from .detect.engine import Engine
from .detect.watchlist import load_watchlist
from .store import open_store

NOTE = "A match means the name imitates the brand. It is not proof the site is malicious; verify on crt.sh and the site itself."


def _slim(r: dict) -> dict:
    keep = ("unicode_hostname", "hostname", "registrable", "brand_id", "score", "severity", "techniques",
            "reasons", "issuer", "issued_at", "logged_at", "log_slug", "log_index", "san_count")
    out = {k: r.get(k) for k in keep}
    out["crtsh"] = f"https://crt.sh/?q={r.get('registrable')}"
    return out


def run_http(server, host: str, port: int) -> None:
    """Serve over streamable HTTP on either SDK generation."""
    try:
        server.run("streamable-http", host=host, port=port)
    except TypeError:  # mcp 1.x takes host/port from settings
        server.settings.host = host
        server.settings.port = port
        server.run(transport="streamable-http")


def build_server(*, db: str, watchlist_path: str):
    watchlist = load_watchlist(watchlist_path)
    engine = Engine(watchlist, min_score=0)
    store = open_store(db)
    ready = asyncio.Lock()
    state = {"init": False}

    async def get_store():
        async with ready:
            if not state["init"]:
                await store.init()
                state["init"] = True
        return store

    mcp = _Server(
        "clone-radar",
        instructions=(
            "Clone Radar watches Certificate Transparency logs for new domains that imitate brands on a "
            "watchlist (Ghanaian banks, mobile money, payments and government services by default). Use it to "
            "answer questions like 'any new MTN MoMo lookalikes today?' or 'is this link imitating my bank?'. "
            + NOTE
        ),
    )

    @mcp.tool()
    async def recent_lookalikes(brand: str | None = None, hours: float = 24, min_score: int = 60, limit: int = 25) -> dict:
        """Newest lookalike domains caught by the radar.

        Args:
            brand: brand id from list_brands (e.g. "mtn", "ecobank"); omit for all brands
            hours: how far back to look (default 24)
            min_score: 0-100; 55 medium, 70 high, 85 critical (default 60)
            limit: max rows, up to 100
        """
        s = await get_store()
        rows = await s.recent(limit=max(1, min(limit, 100)), brand=brand, min_score=min_score, hours=hours)
        return {"count": len(rows), "sightings": [_slim(r) for r in rows], "note": NOTE}

    @mcp.tool()
    async def brand_activity(hours: int = 168) -> dict:
        """Which brands are being imitated most, with distinct domains and the strongest match per brand.

        Args:
            hours: window in hours (default 168 = 7 days)
        """
        s = await get_store()
        summary, hourly = await asyncio.gather(s.brand_summary(hours=hours), s.hourly(hours=min(hours, 24 * 14)))
        names = {b.id: b.name for b in watchlist.brands}
        for r in summary:
            r["brand_name"] = names.get(r["brand_id"], r["brand_id"])
        return {"hours": hours, "brands": summary, "hourly": hourly, "note": NOTE}

    @mcp.tool()
    async def check_domain(domain: str) -> dict:
        """Score any domain name against the watchlist and show whether the radar has seen certificates for it.

        Args:
            domain: a hostname or URL, e.g. "mtn-momo-bonus.xyz" or "https://ecobank-login.top/verify"
        """
        name = domain.strip().lower()
        for p in ("https://", "http://"):
            if name.startswith(p):
                name = name[len(p):]
        name = name.split("/", 1)[0].split(":", 1)[0]
        if not name.isascii():
            name = name.encode("idna").decode("ascii")
        matches = engine.analyze(name)
        seen = []
        if matches:
            s = await get_store()
            seen = [_slim(r) for r in (await s.domain_history(matches[0].registrable))[:10]]
        return {"domain": name, "matches": [m.to_dict() for m in matches], "seen_in_ct": seen, "note": NOTE}

    @mcp.tool()
    async def domain_history(registrable: str) -> dict:
        """Every certificate sighting the radar recorded for one registrable domain (e.g. "ecobank-gh.xyz")."""
        s = await get_store()
        rows = await s.domain_history(registrable)
        return {"registrable": registrable.lower(), "sightings": [_slim(r) for r in rows], "note": NOTE}

    @mcp.tool()
    async def radar_status() -> dict:
        """Totals for the last 24 hours and the position in each CT log the radar follows."""
        s = await get_store()
        totals, cursors = await asyncio.gather(s.totals(hours=24), s.cursors())
        return {"totals": totals, "logs": cursors}

    @mcp.tool()
    def list_brands() -> list[dict]:
        """The brands on the watchlist, their official domains and the words that mean them."""
        return [{"id": b.id, "name": b.name, "sector": b.sector, "official": sorted(b.official),
                 "keywords": [k.word for k in b.keywords]} for b in watchlist.brands]

    return mcp
