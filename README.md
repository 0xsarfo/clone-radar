# Clone Radar

Clone Radar reads Certificate Transparency logs as they grow and flags new domains that imitate the brands you protect. By default those are Ghana's banks, mobile money, payment apps and government services. A lookalike site needs an HTTPS certificate before most people will trust it, and every public certificate has to be published in a CT log first. So the name shows up here seconds after the certificate is issued, usually before the site has sent its first link.

```text
 99  www-lcloud-login.help        ->  Apple          [critical; lookalike-chars, typo]
 92  www.mıсrosoft.ph             ->  Microsoft 365  [critical; homoglyph, brand-label]
 96  cache.netflix.com.sg-idc01.server-vvip.sbs  ->  Netflix  [critical; official-in-subdomain]
```
*Real names from a two-minute run on 8 Dec 2026 with the example global watchlist. `mıсrosoft` uses a Turkish dotless ı and a Cyrillic с.*

> **A match means a name imitates a brand. It does not mean the site is malicious.** Clone Radar never calls a domain a scam. It shows the evidence (the certificate, the CT log entry, the reasons for the score) and links to crt.sh so anyone can check.

![Checking names on the dashboard](docs/media/check-a-name.gif)

A 90-second walkthrough of the live dashboard: [docs/media/clone-radar-demo.mp4](docs/media/clone-radar-demo.mp4). Everything in it is live data from a run on 8 Dec 2026 (TimescaleDB on Tiger Cloud); only the cursor dot and captions were added for the recording.

## What it does

- **Reads both kinds of CT log.** It handles the classic RFC 6962 API and the newer static-ct ("tiled") logs. Let's Encrypt and Google now publish only as tiles, so tools that only speak the old API miss most new certificates. Logs are discovered from Chrome's official log list and chosen by their temporal shard, so the radar follows the logs where today's certificates land.
- **Keeps up with the firehose.** Across all current logs that's about 3,400 entries per second (measured 8 Dec 2026). A hand-written DER parser handles about 23,000 certificates per second per core and is checked against `cryptography` in the tests. Parsing and detection run in a process pool, so the network loop never blocks.
- **Never loses its place.** Each log's position is saved after every in-order batch. Tiles are fetched concurrently but committed in order, so a restart resumes exactly where it stopped. Each log backs off on its own when it has trouble.
- **Explains every match.** Each sighting carries its techniques, plain-English reasons, the issuer, validity dates, the CT log and index, and the other names on the same certificate.
- **Stores it in TimescaleDB** (Tiger Cloud or self-hosted). Sightings and scan stats are hypertables, the dashboard reads continuous aggregates with real-time aggregation, and old scan stats are compressed and then dropped. Plain PostgreSQL and SQLite also work, with the same API.
- **Lets AI agents query it.** An MCP server lets Claude, Cursor or any MCP client ask things like "any new MoMo lookalikes today?"

## Detection

Every name is reduced to its registrable domain using the Public Suffix List, including private suffixes. On `mtn-promo.pages.dev`, the attacker controls `mtn-promo`, not `pages.dev`. Each label is then compared with the watchlist in three forms: as written, with lookalike characters from other alphabets folded to Latin (Unicode TR39 confusables), and with digit and shape swaps undone (`0→o`, `1→l/i`, `rn→m`, `vv→w`).

| Technique | Example | Base score |
|---|---|---|
| `official-in-subdomain` | `mtn.com.gh.secure-verify.top` | 90 |
| `homoglyph` | `ecоbank.com` (Cyrillic о) | 88–92 |
| `lookalike-chars` | `ec0bank.online`, `rnomo-gh.com` | +8 |
| `typo` (1–2 edits, transpositions included) | `stanbik.com` | 64–78 |
| `brand-label` | `ecobank.online` | 72 |
| `combo` | `ecobank-login-verify.xyz` | 58–66 |
| `subdomain` | `telecel.login-gh.com` | 50–58 |

Lure words (`login`, `verify`, `bonus`, `cashout`…), Ghana words (`gh`, `accra`, `cedi`…), cheap throwaway TLDs, punycode and several brands on one certificate add to the score. Severity: **critical** at 85 or above, **high** 70–84, **medium** 55–69.

**Keeping false positives down.** This matters as much as catching things:
- A token that is a real word is never reported as a typo. `finance` is not a typo of `binance`, and `cloud` is not a typo of `icloud`. A 230,000-word public-domain dictionary is bundled for this.
- When a brand word is one letter plus a dictionary word (`i`+`cloud`), changing that letter gives another ordinary name (`gcloud`, `hcloud`), so it doesn't count. The exception is a visual swap: `lcloud` is still caught.
- Brand words of four letters or fewer (`mtn`, `momo`, `gra`) only count next to a context word, because `mountainmtn` and `momo-bakery` aren't attacks.
- A brand word buried inside an unrelated word (`transamazonica`) scores below the default threshold.
- Each brand's official domains, and their subdomains, are never flagged.

Fuzzy matching uses a bigram count filter (k edits can destroy at most 3k distinct bigrams), so the exact edit-distance check only runs on real candidates. That gives about 20,000 names per second per core on random input.

## Quick start (local, no database server)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

cloneradar check xn--ecbank-xqf.com mtn.com.gh.verify-now.top momo-bakery.com
cloneradar logs --rate 10            # which logs receive today's certificates, and how fast
cloneradar run --profile lite        # watcher + dashboard on http://127.0.0.1:8000
```

Ghanaian brands are imitated far less often than global ones, so a fresh Ghana run can stay quiet for a while. To see the radar working straight away, run it with the global example list:

```bash
cloneradar run --profile lite --watchlist examples/watchlist-global.yaml --db sqlite:///demo.db
```

### Profiles and bandwidth

| Profile | Logs | Entries/s | Download |
|---|---|---|---|
| `lite` | Let's Encrypt + Google main shards | ~500 | ~0.8 MB/s |
| `balanced` (default) | one main-shard log per operator, tiled preferred | ~1,400 | ~2 MB/s |
| `full` | every log receiving today's certificates | ~3,400 | ~5 MB/s |

*Measured 8 Dec 2026; an entry is about 1.5 KB on the wire.*

Browsers require certificates to be logged with at least two different operators, so `balanced` sees most certificates at a fraction of `full`'s bandwidth. Use `lite` on a laptop or a metered connection.

## Running on Tiger Cloud (TimescaleDB)

1. Create a service in Tiger Cloud and copy its connection string.
2. Point the radar at it and create the schema:

```bash
export CLONERADAR_DB='postgresql://tsdbadmin:…@….tsdb.cloud.timescale.com:…/tsdb?sslmode=require'
cloneradar init-db        # -> ok: postgres + TimescaleDB
cloneradar run --host 0.0.0.0
```

`init-db` creates:

| Object | What it is |
|---|---|
| `sightings` | hypertable on `issued_at` (7-day chunks), deduplicated per certificate, brand and hostname |
| `scan_stats` | hypertable on `ts`: entries, names, matches and lag per log every 10 s |
| `sightings_hourly` | continuous aggregate: lookalikes per hour, brand and severity (real-time) |
| `scan_stats_minutely` | continuous aggregate: certificates scanned per minute (real-time) |
| policies | aggregate refresh every 10 min and 1 min; `scan_stats` compressed after 7 days and dropped after 90 |

Without the TimescaleDB extension, the same names are created as ordinary views and everything keeps working.

## MCP server

```bash
claude mcp add clone-radar -- cloneradar mcp --db "$CLONERADAR_DB" --watchlist "$PWD/watchlist.yaml"
```

Claude Desktop / Cursor (`mcpServers`):

```json
{
  "clone-radar": {
    "command": "/path/to/.venv/bin/cloneradar",
    "args": ["mcp", "--db", "postgresql://…", "--watchlist", "/path/to/watchlist.yaml"]
  }
}
```

Tools: `recent_lookalikes`, `brand_activity`, `check_domain`, `domain_history`, `radar_status`, `list_brands`. All are read-only. `cloneradar mcp --http` serves the same tools over streamable HTTP.

## API

| Endpoint | |
|---|---|
| `GET /api/sightings?brand=&min_score=&hours=&limit=&before_id=` | newest first |
| `GET /api/stream` | server-sent events, one `sighting` event per new row |
| `GET /api/check?domain=` | score any name or URL (rate-limited) |
| `GET /api/hourly?hours=48` | hourly rollup |
| `GET /api/brands` | watchlist with 7-day activity |
| `GET /api/status` | totals, log positions and live watcher health |
| `GET /api/domain/{registrable}` | every sighting of one domain |

Interactive docs are at `/api/docs`.

## Watchlist

```yaml
brands:
  - id: ecobank
    name: Ecobank
    sector: Bank
    country: GH
    official: [ecobank.com]            # never flagged, nor their subdomains
    keywords: [ecobank]                # 6+ letters: typos are matched too
  - id: mtn
    name: MTN / MoMo
    official: [mtn.com.gh, mtn.com]
    keywords:
      - mtnmomo
      - {word: momo, needs_context: true}   # short or common: needs a lure/Ghana/context word
    context: [cashout, airtime, bundle]
```

The official domains in `watchlist.yaml` were checked with live DNS on 8 Dec 2026. To protect your own brand, add an entry and restart.

## Deploy

- **Docker Compose** (TimescaleDB plus the radar): `docker compose up -d`, then open http://127.0.0.1:8000
- **Any VPS**: `deploy/clone-radar.service` (hardened systemd unit) and `deploy/Caddyfile` (HTTPS, with streaming kept on for the live feed)
- **Split roles**: run `cloneradar watch` on one machine and `cloneradar serve` on others, all pointed at the same database

## Architecture

```text
 Chrome log list ──> log selection (temporal shards, profile)
                          │
      ┌───────────────────┼────────────────────┐
  tiled logs (checkpoint + data tiles)     RFC 6962 logs (get-sth + get-entries)
      └──── async fetch, N in flight per log, in-order commit ────┘
                          │ bytes
                 process pool: leaf decode → DER parse → names → engine
                          │ sightings (deduped by issuer+serial across logs and precerts)
            TimescaleDB hypertables + continuous aggregates
               │                 │                      │
          dashboard + SSE     JSON API              MCP server
```

## Tests

```bash
pytest -q                                                   # SQLite
CLONERADAR_TEST_PG=postgresql://localhost/test pytest -q    # also against PostgreSQL/TimescaleDB
```

The suite includes a real 256-entry Let's Encrypt data tile, with the DER parser checked field by field against `cryptography`, plus an end-to-end watcher run against a fake log that checks resume-after-restart. CI runs the suite and checks that the hypertables and continuous aggregates are created on TimescaleDB.

## What it can't see

Clone Radar only sees names that appear in a certificate. Some lookalikes never put one there:

- **Subdomains on shared hosting.** A clone at `brand-login.github.io`, `*.pages.dev`, `*.vercel.app` or `*.netlify.app` is usually covered by the platform's wildcard certificate (`*.github.io`). The brand name never reaches a CT log, so the radar never sees it. To cover these, feed the hostnames from another source (DNS logs, links people report, search results) into `GET /api/check`.
- **Wildcard certificates in general.** If someone gets `*.example-host.com` and later serves `brand.example-host.com`, the brand label is not in the certificate.
- **Plain HTTP sites and sites behind a CDN certificate** that lists only the CDN's names.

A clean scan means no certificate was issued for a lookalike name. It does not mean no lookalike exists.

## Responsible use

Clone Radar only reads public CT data and never visits the domains it finds. If you report a lookalike to a registrar, host or brand, send the evidence (certificate, CT entry, crt.sh link) and let them decide. Don't publish a list of domains as "scams". A lookalike name might be a parody, a reseller, a security test or a coincidence.

## License

MIT. Bundled data: Public Suffix List (MPL-2.0) and a word list derived from Webster's Second International (public domain).
