import gzip
from pathlib import Path

import pytest

from cloneradar.detect.engine import Engine
from cloneradar.detect.watchlist import load_watchlist

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def watchlist():
    return load_watchlist(ROOT / "watchlist.yaml")


@pytest.fixture(scope="session")
def engine(watchlist):
    return Engine(watchlist, min_score=0)


@pytest.fixture(scope="session")
def real_tile():
    """A real 256-entry data tile from Let's Encrypt's Sycamore 2027h1 log (public CT data)."""
    data = gzip.decompress((FIXTURES / "sycamore2027h1_tile.bin.gz").read_bytes())
    first = int((FIXTURES / "sycamore2027h1_tile.index").read_text())
    return data, first
