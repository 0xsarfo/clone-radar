"""The watchlist: which brands to protect, the words that mean them, and their real domains.

YAML shape (see watchlist.yaml):

    brands:
      - id: ecobank
        name: Ecobank
        sector: Bank
        country: GH
        official: [ecobank.com]          # registrable domains the brand really owns
        keywords:
          - ecobank                      # plain string: defaults by length
          - {word: eco, fuzzy: false, needs_context: true}
        ignore: ["^ecobankfoundation\\\\."]  # optional regexes on the full hostname

Keyword defaults: fuzzy matching (typos) only for words of 6+ letters (two edits from 11+), and words of
4 letters or fewer need a context word (a lure like "login" or "momo", or a Ghana word)
before they count, because short words collide with ordinary names.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass(frozen=True, slots=True)
class Keyword:
    word: str
    fuzzy: bool
    needs_context: bool
    max_distance: int


@dataclass(slots=True)
class Brand:
    id: str
    name: str
    sector: str = ""
    country: str = ""
    official: frozenset[str] = frozenset()
    keywords: tuple[Keyword, ...] = ()
    context: frozenset[str] = frozenset()  # extra words that count as context for this brand
    ignore: tuple[re.Pattern, ...] = ()

    def is_official(self, hostname: str, registrable: str) -> bool:
        if registrable in self.official:
            return True
        return any(hostname == d or hostname.endswith("." + d) for d in self.official)

    def is_ignored(self, hostname: str) -> bool:
        return any(p.search(hostname) for p in self.ignore)


@dataclass(slots=True)
class Watchlist:
    brands: list[Brand] = field(default_factory=list)

    def by_id(self, brand_id: str) -> Brand | None:
        return next((b for b in self.brands if b.id == brand_id), None)

    @property
    def all_official(self) -> frozenset[str]:
        out: set[str] = set()
        for b in self.brands:
            out |= b.official
        return frozenset(out)


_WORD_RE = re.compile(r"^[a-z0-9]+$")


def _keyword(spec) -> Keyword:
    if isinstance(spec, str):
        spec = {"word": spec}
    word = str(spec["word"]).lower().strip()
    if not _WORD_RE.match(word):
        raise ValueError(f"keyword {word!r} must be lowercase letters/digits only (hyphens are split off during matching)")
    n = len(word)
    fuzzy = bool(spec.get("fuzzy", n >= 6))
    # Two-edit typos only for long words: at 10 letters 'expresstry' is two edits from 'expresspay'.
    default_dist = 0 if not fuzzy else (2 if n >= 11 else 1)
    return Keyword(
        word=word,
        fuzzy=fuzzy,
        needs_context=bool(spec.get("needs_context", n <= 4)),
        max_distance=int(spec.get("max_distance", default_dist)),
    )


def parse_watchlist(data: dict) -> Watchlist:
    brands: list[Brand] = []
    seen: set[str] = set()
    for raw in data.get("brands", []):
        bid = str(raw["id"])
        if bid in seen:
            raise ValueError(f"duplicate brand id {bid}")
        seen.add(bid)
        keywords = tuple(_keyword(k) for k in raw.get("keywords", []))
        if not keywords:
            raise ValueError(f"brand {bid} has no keywords")
        brands.append(
            Brand(
                id=bid,
                name=str(raw.get("name", bid)),
                sector=str(raw.get("sector", "")),
                country=str(raw.get("country", "")).upper(),
                official=frozenset(d.lower().strip(".") for d in raw.get("official", [])),
                keywords=keywords,
                context=frozenset(str(w).lower() for w in raw.get("context", [])),
                ignore=tuple(re.compile(p) for p in raw.get("ignore", [])),
            )
        )
    return Watchlist(brands)


def load_watchlist(path: str | Path) -> Watchlist:
    with open(path, encoding="utf-8") as fh:
        return parse_watchlist(yaml.safe_load(fh) or {})
