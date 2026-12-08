"""Score a hostname against the watchlist and explain why it looks like a brand.

The engine is deliberately explainable: every match carries the techniques it found
and plain-English reasons, because a person has to decide what to do with it and the
tool must never call a domain a scam on its own. A score says "this name imitates
brand X this strongly", not "this site is malicious".

Techniques detected
-------------------
official-in-subdomain  the brand's real domain used as a prefix: mtn.com.gh.verify-now.xyz
homoglyph              non-Latin letters that render like the brand: ecоbank (Cyrillic о)
lookalike-chars        digit/shape swaps: ec0bank, rnomo -> momo
typo                   1-2 edits away (insert, delete, substitute, transpose): stanbik
brand-label            the brand word as the whole registered name on another TLD: ecobank.online
combo                  brand word glued or hyphenated to other words: ecobank-login-verify
subdomain              brand word as a subdomain of an unrelated domain: ecobank.some-host.com
"""

from __future__ import annotations

import gzip
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

from .confusables import ascii_trick_variants, decode_idn_label, unicode_skeleton
from .psl import PublicSuffixList, default_psl
from .watchlist import Brand, Keyword, Watchlist

# Words phishing kits put next to a brand to make a link look like a real service page.
LURE_WORDS = frozenset(
    """
    login logon signin sign-in verify verification secure security account accounts update
    confirm auth authenticate otp pin kyc unlock unblock reset recover recovery support help
    helpdesk care customer service services portal online web mobile app apps wallet pay payment
    payments cashout cash transfer send receive bonus promo promotion reward rewards gift gifts
    free claim win winner giveaway prize loan loans credit grant refund refunds jobs job recruit
    recruitment careers official alert alerts notice billing invoice bank banking ebank ibank
    momo money mobilemoney agent agents data bundle bundles airtime offer offers deal deals
    validate validation activate activation access client clients member members user users
    renew renewal register registration apply application enroll enrol status track tracking
    pension benefit benefits subsidy relief payout payouts withdraw withdrawal deposit
    """.split()
)
# Generic words that also appear on countless honest sites. They nudge a score but are not
# enough, on their own, to give a short brand word like "momo" its context.
WEAK_LURES = frozenset(
    "web online mobile app apps portal data user users client clients member members access service services "
    "official agent agents job jobs careers recruit recruitment bank banking ebank ibank money mobilemoney deal deals "
    "offer offers status track tracking".split()
)
GHANA_WORDS = frozenset({"gh", "ghana", "accra", "kumasi", "tema", "takoradi", "cedi", "cedis", "ghs", "gha"})
# TLDs that are cheap to register and common for short-lived sites. This only nudges a
# score; it says nothing about any individual domain.
RISKY_TLDS = frozenset(
    """
    xyz top click shop online site icu live buzz club store vip win bid loan work cyou rest
    sbs cfd bond quest lol mom monster beauty hair skin makeup boats autos yachts homes motorcycles
    support help info biz cc pw tk ml ga cf gq
    """.split()
)

@lru_cache(maxsize=1)
def common_words() -> frozenset[str]:
    """~230k English words (Webster's 2nd, public domain) plus modern web words.

    A token that is a real word is never reported as a typo of a brand: 'cloud' is not
    a typo of 'icloud' and 'finance' is not a typo of 'binance'.
    """
    raw = resources.files("cloneradar.detect").joinpath("data/common_words.txt.gz").read_bytes()
    return frozenset(gzip.decompress(raw).decode("ascii").split("\n"))


SEVERITY_THRESHOLDS = (("critical", 85), ("high", 70), ("medium", 55), ("low", 0))


def severity_for(score: int) -> str:
    for name, floor in SEVERITY_THRESHOLDS:
        if score >= floor:
            return name
    return "low"


@dataclass(slots=True)
class Match:
    hostname: str  # as seen in the certificate (ASCII / punycode)
    unicode_hostname: str  # decoded, what a victim sees
    registrable: str
    brand_id: str
    brand_name: str
    keyword: str
    score: int
    severity: str
    techniques: tuple[str, ...]
    reasons: tuple[str, ...]
    is_idn: bool = False
    wildcard: bool = False
    lures: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "unicode_hostname": self.unicode_hostname,
            "registrable": self.registrable,
            "brand_id": self.brand_id,
            "brand_name": self.brand_name,
            "keyword": self.keyword,
            "score": self.score,
            "severity": self.severity,
            "techniques": list(self.techniques),
            "reasons": list(self.reasons),
            "is_idn": self.is_idn,
            "wildcard": self.wildcard,
            "lures": list(self.lures),
        }


@dataclass(slots=True)
class _Hit:
    brand: Brand
    kw: Keyword
    kind: str  # brand-label | combo | contains | typo
    tech: str  # plain | homoglyph | lookalike-chars
    in_registrable: bool
    distance: int = 0
    seen_as: str = ""  # the token/label text that matched
    label_idx: int = -1


@dataclass(slots=True)
class _BrandEval:
    hits: list[_Hit] = field(default_factory=list)


def osa_distance(a: str, b: str, limit: int = 3) -> int:
    """Optimal string alignment distance (Damerau-Levenshtein without repeated edits). Stops early past limit."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > limit:
        return limit + 1
    prev2: list[int] | None = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        row_min = cur[0]
        ai = a[i - 1]
        for j in range(1, lb + 1):
            cost = 0 if ai == b[j - 1] else 1
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and ai == b[j - 2] and a[i - 2] == b[j - 1]:
                v = min(v, prev2[j - 2] + 1)
            cur[j] = v
            if v < row_min:
                row_min = v
        if row_min > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[lb]


# Pairs of characters that look alike in common fonts (capital I vs l, 0 vs O...).
_CONFUSABLE_PAIRS = frozenset(
    frozenset(p) for p in ("il", "1l", "1i", "0o", "5s", "vu", "nm", "qg", "8b", "6b", "uv", "ce")
)


def _confusable_swap(token: str, word: str) -> bool:
    """True when token is word with exactly one character replaced by a lookalike."""
    if len(token) != len(word):
        return False
    diffs = [(a, b) for a, b in zip(token, word) if a != b]
    return len(diffs) == 1 and frozenset(diffs[0]) in _CONFUSABLE_PAIRS


def _dictionary_core(word: str) -> str | None:
    """The dictionary word left after removing one letter from either end, if any (icloud -> cloud)."""
    words = common_words()
    for cand in (word[1:], word[:-1]):
        if len(cand) >= 4 and cand in words:
            return cand
    return None


def _bigrams(word: str) -> set[str]:
    return {word[i : i + 2] for i in range(len(word) - 1)}


class Engine:
    def __init__(self, watchlist: Watchlist, psl: PublicSuffixList | None = None, min_score: int = 50):
        self.watchlist = watchlist
        self.psl = psl or default_psl()
        self.min_score = min_score
        self._all_official = watchlist.all_official
        self._exact: dict[str, list[tuple[Brand, Keyword]]] = {}
        # Fuzzy candidates come from a bigram count filter: k edits destroy at most 3k of a
        # word's distinct bigrams (a transposition touches 3), so a token within distance d
        # of keyword w shares at least distinct_bigrams(w) - 3d of them. Only keywords that
        # pass get the exact (and slower) edit-distance check.
        self._fuzzy: list[tuple[Brand, Keyword, int]] = []
        # Brand words that are one letter plus a dictionary word ("i" + "cloud"): an edit to that
        # letter gives another ordinary name (gcloud, hcloud), so such typos are not reported.
        self._typo_core: dict[str, str] = {}
        self._bigram_index: dict[str, list[int]] = {}
        self._known_words = set(LURE_WORDS) | GHANA_WORDS
        sub_words: list[str] = []
        for b in watchlist.brands:
            self._known_words |= b.context
            for k in b.keywords:
                self._exact.setdefault(k.word, []).append((b, k))
                self._known_words.add(k.word)
                sub_words.append(k.word)
                if k.fuzzy and k.max_distance > 0:
                    grams = _bigrams(k.word)
                    idx = len(self._fuzzy)
                    self._fuzzy.append((b, k, max(1, len(grams) - 3 * k.max_distance)))
                    core = _dictionary_core(k.word)
                    if core:
                        self._typo_core[k.word] = core
                    for g in grams:
                        self._bigram_index.setdefault(g, []).append(idx)
        self._known_frozen = frozenset(self._known_words)
        self._dictionary = common_words()
        self._dictionary_and_known = self._dictionary | self._known_frozen
        sub_words.sort(key=len, reverse=True)
        self._sub_re = re.compile("|".join(re.escape(w) for w in sub_words)) if sub_words else None
        # Inside glued words only fairly long lures count ("verify" in "ecobankverify"); short
        # ones like "free" or "care" hide inside too many ordinary words (freedom, career).
        long_lures = sorted((w for w in LURE_WORDS if len(w) >= 5 and "-" not in w), key=len, reverse=True)
        self._lure_re = re.compile("|".join(re.escape(w) for w in long_lures))

    # ------------------------------------------------------------------ helpers

    def _segmentable(self, text: str) -> bool:
        """True if text splits fully into known words (lures, Ghana words, brand words), e.g. 'momobonus'."""
        if not text:
            return True
        return _segment(text, self._known_frozen)

    def _find_lures(self, labels: list[str]) -> list[list[str]]:
        """Lure words per label, in order of appearance."""
        out: list[list[str]] = []
        for lab in labels:
            found: list[str] = []
            for part in re.split(r"[-_]+", lab):
                if part in LURE_WORDS and part not in found:
                    found.append(part)
            for m in self._lure_re.finditer(lab.replace("-", "")):
                if m.group(0) not in found:
                    found.append(m.group(0))
            out.append(found)
        return out

    # ------------------------------------------------------------------ main

    def analyze(self, hostname: str) -> list[Match]:
        h = hostname.strip().lower().rstrip(".")
        wildcard = h.startswith("*.")
        if wildcard:
            h = h[2:]
        if not h or len(h) > 253 or "." not in h:
            return []
        sp = self.psl.split(h)
        if not sp.registrable or sp.registrable in self._all_official:
            return []

        labels = (sp.subdomain.split(".") if sp.subdomain else []) + [sp.label]
        reg_pos = len(labels) - 1
        decoded = [decode_idn_label(lab) for lab in labels]
        suffix_uni = ".".join(decode_idn_label(s)[0] for s in sp.suffix.split("."))
        is_idn = any(flag for _, flag in decoded) or "xn--" in sp.suffix
        uni_labels = [d[0] for d in decoded]
        unicode_host = ".".join(uni_labels + [suffix_uni])

        # Variants per label: (text, technique)
        label_variants: list[list[tuple[str, str]]] = []
        plain_words: list[str] = []
        for raw, uni in zip(labels, uni_labels):
            vs: list[tuple[str, str]] = []
            sk = unicode_skeleton(uni)
            # homoglyph only when a non-Latin character was actually folded to a Latin one
            base_tech = "homoglyph" if sk != uni.lower() else "plain"
            vs.append((sk, base_tech))
            for v in ascii_trick_variants(sk):
                v = _protect_numbers(sk, v)
                if v != sk:
                    vs.append((v, "homoglyph" if base_tech == "homoglyph" else "lookalike-chars"))
            label_variants.append(vs)
            plain_words.append(sk)

        lures_by_label = self._find_lures(plain_words)
        lures = [w for ls in lures_by_label for w in ls]
        tokens_all = {p for lab in plain_words for p in re.split(r"[-_]+", lab) if p}
        ghana = sorted(tokens_all & GHANA_WORDS) or (["gh"] if sp.suffix.endswith("gh") else [])

        hits: dict[str, _BrandEval] = {}

        cur_label = [0]

        def add(hit: _Hit) -> None:
            hit.label_idx = cur_label[0]
            hits.setdefault(hit.brand.id, _BrandEval()).hits.append(hit)

        for i, variants in enumerate(label_variants):
            in_reg = i == reg_pos
            cur_label[0] = i
            label_hit_words: set[str] = set()  # keywords already found in a plainer variant of this label
            for text, tech in variants:
                joined = text.replace("-", "").replace("_", "")
                parts = [p for p in _PART_SPLIT.split(text) if p and not p.isdigit()]
                exact_words: set[str] = set(label_hit_words)
                # 1. the whole label is a brand word
                for b, k in self._exact.get(joined, ()):
                    if k.word in exact_words:
                        continue
                    add(_Hit(b, k, "brand-label", tech, in_reg, 0, text))
                    exact_words.add(k.word)
                # 2. a hyphen-separated part is a brand word
                if len(parts) > 1:
                    for p in parts:
                        for b, k in self._exact.get(p, ()):
                            if k.word not in exact_words:
                                add(_Hit(b, k, "combo", tech, in_reg, 0, text))
                                exact_words.add(k.word)
                # 3. a brand word glued inside the label
                if self._sub_re is not None and len(joined) > 3:
                    for m in self._sub_re.finditer(joined):
                        w = m.group(0)
                        if w in exact_words:
                            continue
                        residual = joined[: m.start()] + joined[m.end() :]
                        residual_digitless = re.sub(r"\d+", "", residual)
                        if self._segmentable(residual_digitless):
                            kind = "combo"  # brand + lure/brand/Ghana words: 'mtnmomobonus'
                        elif _segment(residual_digitless, self._dictionary_and_known):
                            kind = "combo-words"  # brand + ordinary words: 'amazonsilver'
                        else:
                            kind = "contains"  # brand inside an unrelated word: 'transamazonica'
                        if tech == "lookalike-chars" and kind != "combo":
                            # a character swap that only reveals the brand inside an ordinary word is
                            # chance: 'lijunnian' -> 'lijumian' is a name, not Jumia. Keep swaps that
                            # leave brand + lure words ('rnomo-bonus', 'paypa1login').
                            exact_words.add(w)
                            continue
                        for b, k in self._exact.get(w, ()):
                            if len(w) <= 4 and kind != "combo":
                                continue  # 'mtn' inside 'smtnx' is noise; inside 'mtnbonus' it is not
                            add(_Hit(b, k, kind, tech, in_reg, 0, text))
                        exact_words.add(w)
                label_hit_words = set(exact_words)
                # 4. typos of fuzzy brand words, only in the registered name: typo matches inside
                #    long machine-generated subdomains are noise. Digit-split parts are left out
                #    here because they create truncated tokens ('0stbank' -> 'stbank').
                #    Lookalike-character variants must match a brand exactly: a typo on top of a
                #    character swap is too loose ('junnin' -> 'jumim' -> 'jumia').
                if self._fuzzy and in_reg and tech != "lookalike-chars":
                    cands = {p for p in re.split(r"[-_]+", text) if p}
                    cands.add(joined)
                    for tok in cands:
                        if len(tok) < 4 or len(tok) > 40 or tok in self._exact or tok in self._dictionary:
                            continue
                        counts: dict[int, int] = {}
                        for g in _bigrams(tok):
                            for fi in self._bigram_index.get(g, ()):
                                counts[fi] = counts.get(fi, 0) + 1
                        for fi, c in counts.items():
                            b, k, need = self._fuzzy[fi]
                            if c < need or k.word in exact_words or abs(len(tok) - len(k.word)) > k.max_distance:
                                continue
                            core = self._typo_core.get(k.word)
                            if core and core in tok and not _confusable_swap(tok, k.word):
                                continue
                            if _edit_in_short_prefix(tok, k.word) and not _confusable_swap(tok, k.word):
                                continue
                            dist = osa_distance(tok, k.word, k.max_distance)
                            if 0 < dist <= k.max_distance:
                                t2 = "lookalike-chars" if tech == "plain" and _confusable_swap(tok, k.word) else tech
                                add(_Hit(b, k, "typo", t2, in_reg, dist, tok))
                                exact_words.add(k.word)

        if not hits:
            return []

        sub_text = sp.subdomain
        results: list[Match] = []
        for bid, ev in hits.items():
            brand = ev.hits[0].brand
            if brand.is_official(h, sp.registrable) or brand.is_ignored(h):
                continue
            own_words = {k.word for k in brand.keywords}
            brand_lures = [w for w in lures if not any(w in k for k in own_words)]
            strong_lures = [w for w in brand_lures if w not in WEAK_LURES]
            ctx_words = sorted(tokens_all & brand.context)
            has_context = bool(strong_lures or ghana or ctx_words)
            embedded = next((d for d in sorted(brand.official, key=len, reverse=True) if sub_text and (sub_text == d or sub_text.endswith("." + d) or ("." + d + ".") in ("." + sub_text + ".") or sub_text.startswith(d + "."))), None)

            best: tuple[int, _Hit] | None = None
            for hit in ev.hits:
                if hit.kw.needs_context and not has_context and hit.tech != "homoglyph" and not embedded:
                    continue
                s = _base_score(hit)
                if best is None or s > best[0]:
                    best = (s, hit)
            if best is None and not embedded:
                continue

            techniques: list[str] = []
            reasons: list[str] = []
            if embedded:
                score = 90
                techniques.append("official-in-subdomain")
                reasons.append(f"Puts {brand.name}'s real domain {embedded} in front of an unrelated domain ({sp.registrable}).")
                hit = best[1] if best else ev.hits[0]
            else:
                score, hit = best  # type: ignore[misc]
            kw = hit.kw.word
            if hit.tech == "homoglyph":
                techniques.append("homoglyph")
                reasons.append(f"Spells '{kw}' with lookalike non-Latin characters ({_label_shown(hit, labels, uni_labels)}).")
            elif hit.tech == "lookalike-chars":
                techniques.append("lookalike-chars")
                reasons.append(f"Swaps letters for lookalike characters to spell '{kw}' ({hit.seen_as}).")
            if hit.kind == "typo":
                techniques.append("typo")
                edits = "one edit" if hit.distance == 1 else f"{hit.distance} edits"
                reasons.append(f"'{hit.seen_as}' is {edits} away from '{kw}'.")
            elif hit.kind == "brand-label" and hit.in_registrable:
                techniques.append("brand-label")
                reasons.append(f"Registers the brand word '{kw}' itself on another domain ending (.{sp.suffix}).")
            elif hit.kind in ("combo", "combo-words", "contains") and hit.in_registrable:
                techniques.append("combo")
                reasons.append(f"Builds the registered name around the brand word '{kw}'.")
            if not hit.in_registrable and "official-in-subdomain" not in techniques:
                techniques.append("subdomain")
                reasons.append(f"Uses '{kw}' as a subdomain of an unrelated domain ({sp.registrable}).")

            same_label = set(lures_by_label[hit.label_idx]) if 0 <= hit.label_idx < len(lures_by_label) else set()
            near_strong = [w for w in strong_lures if w in same_label]
            if near_strong:
                score += 8 + (4 if len(near_strong) > 1 else 0)
            elif strong_lures:
                score += 4
            elif brand_lures:
                score += 3
            if brand_lures:
                reasons.append("Adds words used on login and payout pages: " + ", ".join(brand_lures[:4]) + ".")
            elif ctx_words:
                score += 4
                reasons.append("Adds words tied to this brand's services: " + ", ".join(ctx_words[:4]) + ".")
            if ghana and brand.country == "GH":
                score += 4
                reasons.append("Targets Ghana: " + ", ".join(ghana) + ".")
            tld = sp.suffix.rsplit(".", 1)[-1]
            if tld in RISKY_TLDS:
                score += 6
                reasons.append(f"Uses .{tld}, a cheap domain ending common for short-lived sites.")
            if is_idn and "homoglyph" not in techniques:
                score += 3
            if wildcard:
                score += 2
            score = min(score, 99)
            if score < self.min_score:
                continue
            results.append(
                Match(
                    hostname=("*." if wildcard else "") + h,
                    unicode_hostname=("*." if wildcard else "") + unicode_host,
                    registrable=sp.registrable,
                    brand_id=brand.id,
                    brand_name=brand.name,
                    keyword=kw,
                    score=score,
                    severity=severity_for(score),
                    techniques=tuple(dict.fromkeys(techniques)),
                    reasons=tuple(reasons),
                    is_idn=is_idn,
                    wildcard=wildcard,
                    lures=tuple(brand_lures),
                )
            )
        if len(results) > 1:  # one name imitating several brands is a kit, not a coincidence
            for r in results:
                r.score = min(r.score + 5, 99)
                r.severity = severity_for(r.score)
        results.sort(key=lambda m: -m.score)
        return results

    def analyze_many(self, hostnames: list[str]) -> list[Match]:
        """Analyze a certificate's names; keep the best match per (registrable domain, brand)."""
        best: dict[tuple[str, str], Match] = {}
        for name in hostnames:
            for m in self.analyze(name):
                key = (m.registrable, m.brand_id)
                cur = best.get(key)
                if cur is None or m.score > cur.score:
                    best[key] = m
        return sorted(best.values(), key=lambda m: -m.score)


_GENERIC_SUFFIXES = ("bank", "pay", "cash", "money", "group", "plc", "app", "online", "card")


def _edit_in_short_prefix(token: str, word: str) -> bool:
    """For brand words made of a short distinctive part plus a generic suffix ('absa'+'bank',
    'gt'+'bank'), an edit inside the short part makes a different name ('aba bank', 'st bank'),
    not a typo. Edits inside the generic part ('ecobamk') still count."""
    for suf in _GENERIC_SUFFIXES:
        if word.endswith(suf) and len(word) > len(suf):
            prefix = word[: -len(suf)]
            if len(prefix) >= 5:
                return False
            return token.endswith(suf) and token[: -len(suf)] != prefix
    return False


def _protect_numbers(original: str, variant: str) -> str:
    """Undo digit-to-letter swaps in hyphen parts that are (almost) all digits: '5517' is a
    number, not 'ssit'."""
    op, vp = original.split("-"), variant.split("-")
    if len(op) != len(vp):
        return variant
    return "-".join(o if sum(c.isalpha() for c in o) < 2 else v for o, v in zip(op, vp))


_PART_SPLIT = re.compile(r"[-_]+|(?<=\d)(?=[a-z])|(?<=[a-z])(?=\d)")


def _base_score(hit: _Hit) -> int:
    if hit.tech == "homoglyph" and hit.kind in ("brand-label", "combo", "contains") and hit.in_registrable:
        return 92 if hit.kind == "brand-label" else 88
    if hit.kind == "brand-label":
        base = 72 if hit.in_registrable else 58
    elif hit.kind == "combo":
        base = 66 if hit.in_registrable else 56
    elif hit.kind == "combo-words":
        base = 58 if hit.in_registrable else 50
    elif hit.kind == "contains":
        # brand word inside an unrelated word ('transamazonica'): weak on its own
        base = 50 if hit.in_registrable else 46
    else:  # typo
        base = (78 if hit.distance == 1 else 64) if hit.in_registrable else (60 if hit.distance == 1 else 52)
    if hit.tech == "lookalike-chars":
        base += 8
    elif hit.tech == "homoglyph":
        base += 10
    return base


def _label_shown(hit: _Hit, labels: list[str], uni_labels: list[str]) -> str:
    for raw, uni in zip(labels, uni_labels):
        if raw != uni:
            return f"{uni} = {raw}"
    return hit.seen_as


@lru_cache(maxsize=65536)
def _segment(text: str, words: frozenset[str]) -> bool:
    n = len(text)
    ok = [False] * (n + 1)
    ok[0] = True
    for i in range(1, n + 1):
        for j in range(max(0, i - 20), i):
            if ok[j] and text[j:i] in words:
                ok[i] = True
                break
    return ok[n]
