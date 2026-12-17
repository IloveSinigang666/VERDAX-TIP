# Threat Intelligence Platform (TIP)

A self-hosted threat intelligence platform that ingests open-source intel
from five authoritative sources, normalizes everything to **STIX 2.1**, and
serves it through a React UI, a REST API, live SSE events and a TAXII 2.1
server for external consumers.

![VERDAX-TIP dashboard](TIP.png)

## Data Sources

| Feed | What it provides | Cadence | Auth |
|---|---|---|---|
| **CISA KEV** | Known-exploited vulnerability catalog | hourly | none |
| **FIRST EPSS** | Exploit prediction scores for all CVEs | daily | none |
| **MITRE ATT&CK** | Techniques, groups, malware, software, relationships (STIX 2.1 bundles) | weekly | none |
| **NIST NVD** | CVEs with CVSS, CWE, references (API 2.0) | hourly | API key recommended |
| **AlienVault OTX** | Subscribed pulses → indicators, actors, malware, ATT&CK links | 30 min | free API key required |

Cross-source enrichment happens automatically:

- **KEV ↔ NVD ↔ EPSS** merge onto the same CVE row (CVSS + EPSS + KEV badge).
- **OTX pulses** become STIX `report` objects; their indicators link to threat
  actors, malware families **and ATT&CK techniques** (`uses` / `indicates`
  relationships resolved by technique ID).
- Everything is stored twice: as full-fidelity STIX 2.1 JSONB, and in typed
  tables (indicators, threat_actors, malware, campaigns, attack_patterns,
  vulnerabilities, relationships) for fast queries.

## Architecture

```
React + Vite + TS          Go backend (chi)
  Tailwind dark SOC UI  ──▶ REST API        /api/v1/*
  Recharts / Cytoscape  ──▶ SSE hub         /api/events
  Lucide icons          ──▶ TAXII 2.1       /taxii2/
                            Scheduler ──┐ connectors: kev / epss / attack / nvd / otx
                            Redis locks │ cursors, run history
                                  ▼
                            PostgreSQL (STIX 2.1 JSONB + typed projections)
```

## Prerequisites

- Go 1.27+, Node 20+, Docker Desktop, Git
- API keys (both free): [OTX](https://otx.alienvault.com) ·
  [NVD](https://nvd.nist.gov/developers/request-an-api-key)

## Getting Started

```powershell
# 1. Download the source
git clone https://github.com/IloveSinigang666/VERDAX-TIP.git
cd VERDAX-TIP

# 2. Configure (Linux/macOS: cp .env.example .env)
Copy-Item .env.example .env    # then set OTX_API_KEY / NVD_API_KEY

# 3. Infrastructure
docker compose up -d postgres redis

# 4. Backend (API + scheduler on :8080)
cd backend; go run ./cmd/server

# 5. Frontend (UI on :5173, proxies /api to :8080)
cd frontend; npm install; npm run dev
```

Open **http://localhost:5173**. On boot the backend applies migrations, seeds
the feed registry and starts the first sync round. The NVD first run is a
full backfill (~430k CVEs, ~2 min with an API key); the OTX first run
ingests subscribed pulses in resumable 1,000-pulse chunks.

## API

### REST (`/api/v1`)

| Area | Endpoints |
|---|---|
| Search | `GET /search?q=` — unified, grouped by entity type |
| Feeds | `GET /feeds`, `GET /feeds/{id}`, `PATCH /feeds/{id}`, `POST /feeds/{id}/sync` |
| Indicators | `GET /indicators?type=&source=&tlp=&q=`, `GET /indicators/{stixID}` |
| Vulnerabilities | `GET /vulnerabilities?kev=&severity=&sort=`, `GET /vulnerabilities/{cveID}` |
| Actors / Malware / Campaigns | `GET /actors`, `/malware`, `/campaigns` (+ `q`, paging) |
| ATT&CK | `GET /attack/matrix?domain=`, `GET /attack/techniques` |
| Entities | `GET /entities/{stixID}` — any STIX object + resolved relationships |
| Graph | `GET /graph?root=&hops=&limit=` |
| Stats | `GET /stats/overview`, `GET /stats/indicator-trend?days=` |
| Investigations | CRUD + `POST /{id}/items`, `DELETE /{id}/items/{itemId}` |
| Reports | `GET /reports`, `POST /reports/generate/{investigationId}` |
| Integrations / Settings | `GET /integrations`, `GET /settings`, `PUT /settings/{key}` |

### TAXII 2.1 (`/taxii2`)

```
GET /taxii2/                                   discovery
GET /taxii2/tip/                               api-root
GET /taxii2/tip/collections/                   indicators | vulnerabilities | attack
GET /taxii2/tip/collections/indicators/objects/?added_after=&limit=&next=
```

STIX 2.1 envelopes with paging. Set `TAXII_API_KEY` in `.env` to require
`Authorization: Bearer <key>`; leave empty for local open access.

### Live events (SSE)

`GET /api/events` → `sync.started`, `sync.finished`, `sync.failed`,
`indicators.new`.

## Design Notes

- **STIX versioning**: older objects never overwrite newer ones (`modified`
  guard on every upsert); batches are deduplicated by STIX ID.
- **Resumable syncs**: JSONB cursors per feed (NVD last-modified, OTX
  `modified_since` + page position), persisted after clean runs.
- **No overlapping runs**: Redis lock per feed, TTL clamped 10–60 min.
- **Bulk loads** (ATT&CK bundles, EPSS CSV, NVD pages) use
  `COPY` into a TEMP table + single `INSERT ... ON CONFLICT` merge.
- **Deterministic IDs**: platform-generated STIX IDs use UUIDv5 under a
  fixed namespace, so re-syncs upsert instead of duplicating.
- Connector panics are contained by the scheduler and never take down the
  API; stale "running" runs are marked aborted on boot.

## Known Limitations / Next Ideas

- OTX actor names are not yet merged with ATT&CK groups (identity resolution
  by alias matching) — the same group can appear as two graph nodes.
- Reports are markdown; PDF export would need a rendering step.
- `retention_days` setting exists but no enforcement job runs yet.
- Frontend bundle includes Cytoscape (~1.3 MB); code-splitting would help.

## Security

- Change the default `POSTGRES_PASSWORD` (`tip_dev_password`) before exposing
  the stack beyond localhost.
- The TAXII 2.1 endpoint is open by default for local tooling — set
  `TAXII_API_KEY` in `.env` to require a bearer token.
- Report vulnerabilities responsibly — see [SECURITY.md](SECURITY.md). Do not
  open public issues containing live intel data or API keys.

## Data Sources & Licenses

| Source | License / Terms |
|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Public domain (U.S. Government) |
| [FIRST EPSS](https://www.first.org/epss/) | Free to use (FIRST.org) |
| [MITRE ATT&CK](https://attack.mitre.org/) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| [NIST NVD](https://nvd.nist.gov/) | Public domain (NIST); [API terms](https://nvd.nist.gov/general/terms-of-use) apply |
| [AlienVault OTX](https://otx.alienvault.com/) | AT&T Cybersecurity terms; free API key required |
| GeoIP: [DB-IP Country Lite](https://db-ip.com/db/lite.php) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) — downloaded automatically at startup |

## License

Licensed under the [Apache License 2.0](LICENSE).
