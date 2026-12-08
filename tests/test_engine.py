import pytest

from cloneradar.detect.confusables import ascii_trick_variants, unicode_skeleton
from cloneradar.detect.engine import Engine, osa_distance
from cloneradar.detect.psl import default_psl
from cloneradar.detect.watchlist import parse_watchlist

# (hostname, brand_id, technique that must be reported)
CATCHES = [
    ("ecobank-login-verify.xyz", "ecobank", "combo"),
    ("xn--ecbank-xqf.com", "ecobank", "homoglyph"),  # Cyrillic о
    ("ec0bank.online", "ecobank", "lookalike-chars"),
    ("ecobamk.com", "ecobank", "lookalike-chars"),  # m for n
    ("stanbik.com", "stanbic", "typo"),
    ("mtn.com.gh.secure-verify.top", "mtn", "official-in-subdomain"),
    ("mtnmomo-bonus.shop", "mtn", "combo"),
    ("momo-cashout-gh.site", "mtn", "combo"),
    ("rnomo-gh.com", "mtn", "lookalike-chars"),  # rn for m
    ("gra-tax-refund.com", "gra", "combo"),
    ("trustchek.com", "trustcheck", "typo"),
    ("hubtel-pay.vercel.app", "hubtel", "combo"),  # private suffix: the attacker owns hubtel-pay.vercel.app
    ("ssnit-pension-update.online", "ssnit", "combo"),
    ("absa-online-banking.com", "absa", "combo"),
    ("ghanacard-renewal.com", "nia", "combo"),
    ("telecel.login-gh.com", "telecel", "subdomain"),
    ("*.telecel-cash.com", "telecel", "brand-label"),
]

# Names that must NOT be flagged: official domains, ordinary words, other businesses.
CLEAN = [
    "www.lijunnian.com", "x.0224-ryanjunniawan.workers.dev",
    "a.junnin.workers.dev", "remote.snsit.co.il", "x.jumra-grill-3d.pages.dev",
    "ecobank.com", "www.ecobank.com", "login.ecobank.com", "mtn.com.gh", "momo.mtn.com.gh",
    "trustcheckapp.com", "api.trustcheckapp.com", "momo-bakery.com", "mountainmtn.com", "graphics.com",
    "grace.org", "absalom.net", "fidelity.com", "mtn.xyz", "corner.com", "telecom.com", "hotel.com",
    "finance-news.com", "cloud.example.com", "jumia.com.gh", "my.jumia.com.ng",
    # false positives seen on live CT traffic, 8 Dec 2026
    "*.cream-siren-5517.chatgpt.site",  # digits 5517 are not 'ssit' (ssnit)
    "www.dev.shop.br0stbank.det.h2977615.stratoserver.net",  # random subdomain, not gtbank
    "*.path-momo-web.pages.dev",  # 'web' is not context for momo
    "*.expresstry7.workers.dev",  # two edits from expresspay is too far at 10 letters
    "*.mobile-job-sync.aba-bank.workers.dev",  # ABA Bank is another bank, not a typo of Absa
]


@pytest.mark.parametrize("host,brand,tech", CATCHES)
def test_catches(engine, host, brand, tech):
    ms = engine.analyze(host)
    assert ms, f"{host} not flagged"
    m = ms[0]
    assert m.brand_id == brand
    assert tech in m.techniques, (host, m.techniques)
    assert m.score >= 55
    assert m.reasons


@pytest.mark.parametrize("host", CLEAN)
def test_clean(engine, host):
    hits = [m for m in engine.analyze(host) if m.score >= 55]
    assert not hits, f"{host} wrongly flagged: {[(m.brand_id, m.score, m.techniques) for m in hits]}"


def test_homoglyph_scores_critical_and_decodes(engine):
    m = engine.analyze("xn--ecbank-xqf.com")[0]
    assert m.severity == "critical"
    assert m.unicode_hostname == "ecоbank.com"  # Cyrillic о
    assert m.is_idn


def test_official_domain_in_subdomain_is_near_certain(engine):
    m = engine.analyze("mtn.com.gh.secure-verify.top")[0]
    assert m.score >= 90 and m.registrable == "secure-verify.top"
    assert "mtn.com.gh" in m.reasons[0]  # the longest official domain it hides behind, not mtn.com


def test_analyze_many_keeps_best_per_domain(engine):
    ms = engine.analyze_many(["ecobank-login.xyz", "www.ecobank-login.xyz", "unrelated.org"])
    assert len(ms) == 1 and ms[0].registrable == "ecobank-login.xyz"


def test_short_keywords_need_context():
    wl = parse_watchlist({"brands": [{"id": "x", "name": "X", "official": ["x.com"], "keywords": ["abc"]}]})
    e = Engine(wl, min_score=0)
    assert not e.analyze("abc.org")  # 3-letter word alone is too common
    assert e.analyze("abc-login.org")  # with a lure it counts


def test_dictionary_words_are_not_typos():
    wl = parse_watchlist({"brands": [{"id": "b", "name": "Binance", "official": ["binance.com"], "keywords": ["binance"]},
                                     {"id": "i", "name": "iCloud", "official": ["icloud.com"], "keywords": ["icloud"]}]})
    e = Engine(wl, min_score=0)
    assert not e.analyze("cebu-finance.com")
    assert not e.analyze("cloud.example.org")
    assert not e.analyze("teams.hcloud.fr")  # one letter + dictionary word: another brand, not a typo
    assert e.analyze("www-lcloud-login.help")[0].brand_id == "i"  # l for I is a lookalike, still caught


def test_osa_distance():
    assert osa_distance("stanbic", "stanbic") == 0
    assert osa_distance("stanbik", "stanbic") == 1
    assert osa_distance("tsanbic", "stanbic") == 1  # transposition
    assert osa_distance("ecobank", "xyz", limit=2) == 3


def test_skeletons():
    assert unicode_skeleton("ecоbank") == "ecobank"  # Cyrillic
    assert unicode_skeleton("pаypаl") == "paypal"
    assert unicode_skeleton("écobank") == "ecobank"  # accent
    assert "ecobank" in ascii_trick_variants("ec0bank")
    assert "momo" in ascii_trick_variants("rnomo")
    assert "paypal" in ascii_trick_variants("paypa1")


@pytest.mark.parametrize("host,reg", [
    ("a.b.example.com.gh", "example.com.gh"),
    ("x.mtn-promo.pages.dev", "mtn-promo.pages.dev"),
    ("foo.bar.co.uk", "bar.co.uk"),
    ("www.ck", "www.ck"),  # exception rule !www.ck
    ("a.b.ck", "a.b.ck"),  # wildcard rule *.ck
    ("unknown.tld-xyz", "unknown.tld-xyz"),
])
def test_public_suffix_split(host, reg):
    assert default_psl().split(host).registrable == reg


def test_engine_is_fast_enough(engine):
    import random
    import string
    import time

    rnd = random.Random(7)
    names = ["".join(rnd.choices(string.ascii_lowercase + "-", k=rnd.randint(5, 18))).strip("-") + ".com" for _ in range(5000)]
    t = time.perf_counter()
    for n in names:
        engine.analyze(n)
    rate = len(names) / (time.perf_counter() - t)
    assert rate > 1000, f"only {rate:.0f} names/s"  # ~20k/s on an idle laptop core; CI runners vary
