"""CPU side of the watcher: decode entries, parse certificates, run the engine.

These functions run inside worker processes (ProcessPoolExecutor), so the event loop
only does network I/O and database writes. Each worker builds its own Engine once,
in `init_worker`.
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .ct.der import DERError, parse_certificate, parse_tbs
from .ct.leaf import LeafError, RawEntry, iter_tile_leaves, parse_merkle_tree_leaf
from .detect.engine import Engine
from .detect.watchlist import load_watchlist

_engine: Engine | None = None
MAX_OTHER_NAMES = 25


@dataclass(slots=True)
class BatchResult:
    first_index: int
    next_index: int  # first index NOT covered by this batch
    entries: int = 0
    names: int = 0
    parse_errors: int = 0
    last_timestamp_ms: int = 0
    sightings: list[dict] = field(default_factory=list)


def init_worker(watchlist_path: str, min_score: int) -> None:
    global _engine
    _engine = Engine(load_watchlist(watchlist_path), min_score=min_score)
    _start_parent_watchdog()


def _start_parent_watchdog() -> None:
    """Exit this worker when the watcher process is gone (killed, crashed, OOM). Without this,
    a hard-killed parent leaves idle workers behind."""
    parent = os.getppid()

    def watch() -> None:
        while True:
            time.sleep(2)
            if os.getppid() != parent:
                os._exit(0)

    threading.Thread(target=watch, name="parent-watchdog", daemon=True).start()


def set_engine(engine: Engine) -> None:
    """For in-process use (tests, `cloneradar replay --workers 0`)."""
    global _engine
    _engine = engine


def _cert_key(issuer_raw: bytes, serial: bytes) -> str:
    # The precertificate and the final certificate share issuer and serial, and so does the
    # same certificate in different logs, so this key collapses all of them into one.
    return hashlib.sha256(issuer_raw + b"\x00" + serial).hexdigest()[:32]


def _process(entries, result: BatchResult, log_slug: str) -> BatchResult:
    assert _engine is not None, "worker not initialised"
    for e in entries:
        result.entries += 1
        result.last_timestamp_ms = e.timestamp_ms
        try:
            info = parse_tbs(e.der) if e.is_precert else parse_certificate(e.der)
        except (DERError, StopIteration, IndexError, ValueError):
            result.parse_errors += 1
            continue
        names = info.all_names()
        result.names += len(names)
        matches = _engine.analyze_many(names)
        if not matches:
            continue
        logged_at = datetime.fromtimestamp(e.timestamp_ms / 1000, tz=timezone.utc)
        issued_at = info.not_before or logged_at
        key = _cert_key(info.issuer_raw, info.serial)
        issuer = info.issuer_o or info.issuer_cn
        if info.issuer_o and info.issuer_cn and info.issuer_cn != info.issuer_o:
            issuer = f"{info.issuer_o} ({info.issuer_cn})"
        for m in matches:
            others = [n for n in names if n.lower().lstrip("*.") != m.hostname.lstrip("*.")][:MAX_OTHER_NAMES]
            result.sightings.append({
                **{k: v for k, v in m.to_dict().items() if k not in ("brand_name", "wildcard")},
                "issued_at": issued_at,
                "logged_at": logged_at,
                "is_precert": e.is_precert,
                "issuer": issuer,
                "not_after": info.not_after,
                "serial": info.serial.hex(),
                "cert_key": key,
                "san_count": len(names),
                "other_names": others,
                "log_slug": log_slug,
                "log_index": e.index,
            })
    return result


def process_tile(tile: bytes, tile_first_index: int, skip_before: int, log_slug: str) -> BatchResult:
    """Process a data tile. Entries with index < skip_before were handled earlier and are skipped."""
    res = BatchResult(first_index=max(tile_first_index, skip_before), next_index=tile_first_index)
    try:
        leaves = [e for e in iter_tile_leaves(tile, tile_first_index)]
    except LeafError:
        # A corrupt tile must not stall the log: count it and move past it.
        res.parse_errors += 1
        res.next_index = tile_first_index + 256
        return res
    res.next_index = tile_first_index + len(leaves)
    return _process((e for e in leaves if e.index >= skip_before), res, log_slug)


def process_leaves(leaves: list[bytes], first_index: int, log_slug: str) -> BatchResult:
    """Process RFC 6962 MerkleTreeLeaf blobs."""
    res = BatchResult(first_index=first_index, next_index=first_index + len(leaves))
    parsed: list[RawEntry] = []
    for i, blob in enumerate(leaves):
        try:
            parsed.append(parse_merkle_tree_leaf(blob, first_index + i))
        except LeafError:
            res.parse_errors += 1
            res.entries += 1
    return _process(parsed, res, log_slug)
