"""Pipeline, storage and watcher, end to end on real CT data, without the network."""

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from cloneradar import pipeline
from cloneradar.ct.der import parse_certificate, parse_tbs
from cloneradar.ct.leaf import iter_tile_leaves
from cloneradar.ct.sources import LogInfo
from cloneradar.detect.engine import Engine
from cloneradar.detect.psl import default_psl
from cloneradar.detect.watchlist import parse_watchlist
from cloneradar.store import open_store
from cloneradar.watcher import WatchConfig, Watcher


def _watchlist_for_fixture(real_tile) -> tuple[dict, str]:
    """Build a watchlist whose 'brand' is a long label found in the real tile, so the
    pipeline has something genuine to find."""
    data, first = real_tile
    for e in iter_tile_leaves(data, first):
        info = parse_tbs(e.der) if e.is_precert else parse_certificate(e.der)
        for n in info.all_names():
            label = default_psl().split(n.lstrip("*.")).label
            if label.isalpha() and 7 <= len(label) <= 14:
                return {"brands": [{"id": "fixture", "name": "Fixture", "official": ["example.invalid"],
                                    "keywords": [label]}]}, label
    pytest.skip("no suitable label in fixture")


def test_process_tile_finds_and_describes(real_tile, tmp_path):
    data, first = real_tile
    wl, label = _watchlist_for_fixture(real_tile)
    pipeline.set_engine(Engine(parse_watchlist(wl), min_score=0))
    res = pipeline.process_tile(data, first, first, "test-log")
    assert res.entries == 256 and res.next_index == first + 256 and res.parse_errors == 0
    assert res.names >= 256
    assert res.sightings, "expected the fixture's own label to be found"
    s = res.sightings[0]
    assert label in s["hostname"]
    assert s["log_slug"] == "test-log" and first <= s["log_index"] < first + 256
    assert len(s["cert_key"]) == 32 and s["issuer"]
    # skipping already-processed entries
    res2 = pipeline.process_tile(data, first, first + 200, "test-log")
    assert res2.entries == 56 and res2.next_index == first + 256


NOW = datetime.now(timezone.utc).replace(microsecond=0)


def _sighting(**over):
    now = NOW
    base = dict(issued_at=now - timedelta(minutes=5), logged_at=now, hostname="ecobank-login.xyz",
                unicode_hostname="ecobank-login.xyz", registrable="ecobank-login.xyz", brand_id="ecobank",
                keyword="ecobank", score=84, severity="high", techniques=["combo"], reasons=["r"], lures=["login"],
                is_idn=False, is_precert=True, issuer="Let's Encrypt (E7)", not_after=now + timedelta(days=90),
                serial="0abc", cert_key="k1", san_count=1, other_names=[], log_slug="l", log_index=7)
    base.update(over)
    return base


def _backends():
    import os

    out = ["sqlite"]
    if os.environ.get("CLONERADAR_TEST_PG"):
        out.append("postgres")
    return out


@pytest.fixture(params=_backends())
async def store(request, tmp_path):
    import os

    if request.param == "sqlite":
        s = open_store(f"sqlite:///{tmp_path}/t.db")
        await s.init()
    else:
        s = open_store(os.environ["CLONERADAR_TEST_PG"])
        await s.init()
        async with s.pool.connection() as conn:  # type: ignore[attr-defined]
            await conn.execute("TRUNCATE sightings, scan_stats, log_cursors")
    yield s
    await s.close()


async def test_store_roundtrip(store):
    assert await store.insert_sightings([_sighting(), _sighting()]) == 1  # duplicate ignored
    assert await store.insert_sightings([_sighting(cert_key="k2", score=95, severity="critical")]) == 1
    rows = await store.recent(limit=10)
    assert [r["cert_key"] for r in rows] == ["k2", "k1"]
    assert rows[0]["techniques"] == ["combo"] and rows[0]["is_precert"] is True
    assert len(await store.recent(min_score=90)) == 1
    assert len(await store.after(rows[1]["id"])) == 1
    hourly = await store.hourly(hours=2)
    assert sum(b["sightings"] for b in hourly) == 2
    await store.insert_scan_stats([{"ts": datetime.now(timezone.utc), "log_slug": "l", "entries": 1000, "names": 1800, "matches": 2}])
    t = await store.totals(hours=24)
    assert t["sightings"] == 2 and t["domains"] == 1 and t["entries"] == 1000 and t["critical"] == 1
    assert (await store.brand_summary())[0]["brand_id"] == "ecobank"
    await store.set_cursor("l", 100, 200, "https://x/", "tiled")
    await store.set_cursor("l", 150, 210, "https://x/", "tiled")
    assert await store.get_cursor("l") == 150
    rates = await store.log_rates(minutes=5)
    assert rates[0]["log_slug"] == "l" and int(rates[0]["entries"]) == 1000
    from cloneradar.web.app import _status_from_db

    st = await _status_from_db(store, await store.cursors())
    assert st["logs"][0]["behind"] == 60 and st["rate"] > 0
    assert len(await store.domain_history("ECOBANK-LOGIN.XYZ")) == 2


class FakeTiledClient:
    kind = "tiled"

    def __init__(self, data: bytes, first: int):
        self.data, self.first = data, first
        self.info = None
        self.fetches = 0

    async def tree_size(self):
        return self.first + 256

    async def fetch_tile(self, t, width=256):
        assert t == self.first // 256 and width == 256
        self.fetches += 1
        await asyncio.sleep(0)
        return self.data


async def test_watcher_end_to_end_with_fake_log(real_tile, tmp_path, monkeypatch):
    data, first = real_tile
    wl, label = _watchlist_for_fixture(real_tile)
    wl_path = tmp_path / "wl.yaml"
    import yaml

    wl_path.write_text(yaml.safe_dump(wl))
    fake = FakeTiledClient(data, first)
    import cloneradar.watcher as wmod

    monkeypatch.setattr(wmod, "client_for", lambda http, info: fake)
    info = LogInfo(slug="fake-log", description="Fake", operator="Test", kind="tiled", url="https://fake/",
                   start=None, end=None, state="usable")
    store = open_store(f"sqlite:///{tmp_path}/w.db")
    await store.init()
    cfg = WatchConfig(watchlist_path=str(wl_path), min_score=0, workers=0, backfill=256,
                      stop_after_entries=256, stats_interval=0.05, poll_interval=0.01)
    w = Watcher(store, cfg, logs=[info])
    await asyncio.wait_for(w.run(), timeout=20)
    assert fake.fetches == 1
    assert await store.get_cursor("fake-log") == first + 256
    rows = await store.recent(limit=50)
    assert rows and all(label in r["hostname"] for r in rows)
    t = await store.totals()
    assert t["entries"] == 256
    # restart: resumes from the saved cursor, fetches nothing new
    w2 = Watcher(store, WatchConfig(watchlist_path=str(wl_path), workers=0, stop_after=0.3, poll_interval=0.05), logs=[info])
    await asyncio.wait_for(w2.run(), timeout=10)
    assert fake.fetches == 1
    await store.close()


class NotReadyTiledClient(FakeTiledClient):
    """Checkpoint covers the tile, but storage serves 404 for the first few requests."""

    def __init__(self, data: bytes, first: int, misses: int):
        super().__init__(data, first)
        self.misses = misses

    async def fetch_tile(self, t, width=256):
        if self.misses:
            self.misses -= 1
            from cloneradar.ct.sources import TileNotReady

            raise TileNotReady("https://fake/tile/data/x: HTTP 404")
        return await super().fetch_tile(t, width)


async def test_watcher_waits_for_tile_without_backoff(real_tile, tmp_path, monkeypatch):
    data, first = real_tile
    wl, _ = _watchlist_for_fixture(real_tile)
    wl_path = tmp_path / "wl.yaml"
    import yaml

    wl_path.write_text(yaml.safe_dump(wl))
    fake = NotReadyTiledClient(data, first, misses=3)
    import cloneradar.watcher as wmod

    monkeypatch.setattr(wmod, "client_for", lambda http, info: fake)
    info = LogInfo(slug="slow-log", description="Slow", operator="Test", kind="tiled", url="https://fake/",
                   start=None, end=None, state="usable")
    store = open_store(f"sqlite:///{tmp_path}/n.db")
    await store.init()
    cfg = WatchConfig(watchlist_path=str(wl_path), min_score=0, workers=0, backfill=256,
                      stop_after_entries=256, stats_interval=0.05, poll_interval=0.01)
    w = Watcher(store, cfg, logs=[info])
    # three 404s with the old 5/10/20 s backoff would blow this 3 s budget
    await asyncio.wait_for(w.run(), timeout=3)
    assert fake.misses == 0 and fake.fetches == 1
    assert await store.get_cursor("slow-log") == first + 256
    await store.close()
