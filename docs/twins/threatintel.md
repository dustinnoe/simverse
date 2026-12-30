# Threat Intelligence & IOC Enrichment Twin (`threatintel`)

<div class="sv-banner" markdown="1">
The Threat Intelligence & IOC Enrichment SaaS twin (`internal/twins/saas/threatintel`) emulates both **VirusTotal API v3** (`/api/v3/*`) and **AbuseIPDB API v2** (`/api/v2/*`) over a unified, persistent indicator-of-compromise (IOC) store, paired with a runtime indicator management endpoint (`/api/v1/indicators`). SOAR enrichment playbooks, EDR triage pipelines, and automated containment workflows can query IP, domain, file hash, and URL verdicts, submit URLs for analysis, record analyst comments, report abusive hosts, and publish telemetry events locally with zero external API quota consumption.
</div>

<span class="sv-pill">Twin Name: `threatintel`</span> <span class="sv-pill">Hostnames: `threatintel.simverse`, `virustotal.simverse`, `abuseipdb.simverse`</span> <span class="sv-pill">Telemetry: `core.TelemetryAware`</span>

All protocol surfaces share a single persisted state under the `threatintel` store namespace. Submitting an abuse report via AbuseIPDB `POST /api/v2/report` immediately increments `totalReports`, raises `abuseConfidenceScore`, updates the corresponding IP's VirusTotal v3 detection statistics, and emits a `security` event onto the Simverse `TelemetryBus`.

## Authentication

The twin enforces separate vendor-accurate authentication headers and error envelopes for VirusTotal v3 and AbuseIPDB v2.

### VirusTotal API v3 (`/api/v3/*`)

Requests must supply a valid VirusTotal API key via either:

1. **`x-apikey` header (standard VirusTotal v3):**
   ```text
   x-apikey: <api_key>
   ```
2. **Bearer token:**
   ```text
   Authorization: Bearer <api_key>
   ```

Missing, invalid, or wrong-provider keys (such as sending the default AbuseIPDB key to `/api/v3/*`) return HTTP `401 Unauthorized` with VirusTotal's v3 error envelope:

```json
{
  "error": {
    "code": "WrongCredentialsError",
    "message": "Wrong API key"
  }
}
```

### AbuseIPDB API v2 (`/api/v2/*`)

Requests must supply a valid AbuseIPDB API key via one of:

1. **`Key` header (standard AbuseIPDB v2):**
   ```text
   Key: <api_key>
   ```
2. **`x-apikey` or Bearer token:**
   ```text
   x-apikey: <api_key>
   Authorization: Bearer <api_key>
   ```

Missing, invalid, or wrong-provider keys return HTTP `401 Unauthorized` with AbuseIPDB's v2 error envelope:

```json
{
  "errors": [
    {
      "detail": "Authentication failed. Your API key is either missing, incorrect, or revoked.",
      "status": 401
    }
  ]
}
```

### Built-in Default Credentials

| Credential Type | Accepted Header(s) | Default Value | Scope |
| :--- | :--- | :--- | :--- |
| VirusTotal v3 API Key | `x-apikey`, `Authorization: Bearer` | `simverse-vt-api-key` | `/api/v3/*`, `/api/v1/indicators` |
| AbuseIPDB v2 API Key | `Key`, `x-apikey`, `Authorization: Bearer` | `simverse-abuseipdb-key` | `/api/v2/*`, `/api/v1/indicators` |

Custom credentials can be seeded under `saas.threatintel` using `vt_api_keys` (or `virustotal_api_keys`), `abuseipdb_api_keys` (or `abuseipdb_keys`), or shared `api_keys` / `tokens` / `credentials` / `auth` blocks.

## Pre-Seeded Indicators

On startup and after every reset, the twin bootstraps deterministic malicious and benign indicators so SOAR playbooks immediately receive realistic verdicts without extra setup:

| Indicator | Type | Verdict | Key Attributes |
| :--- | :--- | :--- | :--- |
| `198.51.100.44` | IPv4 | Malicious | Matches `examples/scenarios/incident-response.yaml`; AbuseIPDB confidence `96` (`148` reports), VT `42` malicious detections, tags `["c2", "exfiltration"]` |
| `c2-beacon.bad.simverse` | Domain | Malicious | VT `31` malicious detections, tags `["c2", "beacon", "exfiltration"]`, passive DNS `A` record `198.51.100.44` |
| `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | File (SHA-256) | Malicious | VT `38` malicious detections, `beacon-loader.bin`, tags `["trojan", "dropper", "c2"]` |
| `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | File (EICAR) | Malicious | Lookup by SHA-256, SHA-1 (`3395856ce81f2b7382dee72602f798b642f14140`), or MD5 (`44d88612fea8a8f36de82e1278abb02f`); VT `62` malicious detections |
| `8.8.8.8` | IPv4 | Clean | AbuseIPDB confidence `0` (`isWhitelisted: true`), VT `0` malicious / `72` harmless detections |
| `github.simverse` | Domain | Clean | VT `0` malicious / `74` harmless detections, tags `["vcs", "benign"]` |

## Supported Endpoints

| Surface | Method | Path | Behavior |
| :--- | :--- | :--- | :--- |
| **Health** | `GET` | `/`, `/health` | Unauthenticated health check (`{"status":"ok","service":"threatintel"}`) |
| **VirusTotal v3** | `GET` | `/api/v3/ip_addresses/{ip}` | Return IP reputation, `last_analysis_stats`, `last_analysis_results`, ASN, and tags (valid unknown IPs return zeroed clean stats) |
| **VirusTotal v3** | `GET` | `/api/v3/domains/{domain}` | Return domain reputation, categories, passive DNS records, and engine verdicts (`404 NotFoundError` if unknown) |
| **VirusTotal v3** | `GET` | `/api/v3/files/{hash}` | Look up file verdict by SHA-256, SHA-1, or MD5 hash (`404 NotFoundError` if unknown) |
| **VirusTotal v3** | `POST` | `/api/v3/urls` | Submit a URL (form-encoded `url=...` or JSON `{"url":"..."}`), inherit host reputation if known, store URL + completed analysis, and return analysis ID |
| **VirusTotal v3** | `GET` | `/api/v3/urls/{id}` | Retrieve URL reputation report by URL-safe Base64 ID (unpadded or padded) or URL SHA-256 |
| **VirusTotal v3** | `GET` | `/api/v3/analyses/{id}` | Retrieve completed URL analysis results (`attributes.status`, `attributes.stats`, `meta.url_info`) |
| **VirusTotal v3** | `GET`, `POST` | `/api/v3/{collection}/{id}/comments` | List (`?limit=`, `?cursor=`) or add analyst comments on `ip_addresses`, `domains`, `files`, or `urls`; extracts `#hashtags` into `attributes.tags` |
| **AbuseIPDB v2** | `GET` | `/api/v2/check` | Query IP abuse reputation (`?ipAddress=...&maxAgeInDays=90&verbose`); unknown valid IPs return clean score `0` |
| **AbuseIPDB v2** | `POST` | `/api/v2/report` | Record a stateful abuse report (`ip`, `categories`, `comment`), increment `totalReports`, raise `abuseConfidenceScore`, and emit a `core.TelemetryEvent` |
| **AbuseIPDB v2** | `GET` | `/api/v2/blacklist` | Return IPs meeting `?confidenceMinimum=` (default `75`, accepts `0`–`100`) sorted by confidence descending (supports `?limit=`) |
| **Admin / Seed** | `POST` | `/api/v1/indicators` | Dynamically upsert custom `ip`, `domain`, `file`, or `url` IOC verdicts at runtime |
| **Admin / Seed** | `GET` | `/api/v1/indicators` | List stored indicators (optional `?type=ip\|domain\|file\|url` filter) |
| **Admin / Seed** | `DELETE` | `/api/v1/indicators/{type}/{id}` | Delete a stored indicator by type and canonical identifier |

!!! info "Cross-Twin Telemetry"
    When the twin is registered with a Simverse `TelemetryBus`, mutations emit structured `core.TelemetryEvent` records with `source: "threatintel"`:

    - `POST /api/v2/report` emits `category: "security"`, `severity: "warn"`, `protocol: "abuseipdb"` with `ip`, `categories`, `abuse_confidence_score`, `total_reports`, and `reporter`.
    - `POST /api/v3/urls` emits `category: "security"`, `protocol: "virustotal"` (`severity: "warn"` when malicious detections are non-zero).
    - `POST /api/v3/{collection}/{id}/comments` and `/api/v1/indicators` mutations emit `category: "audit"` events.

## Examples

```bash
# Enrich the incident-response C2 IP on VirusTotal v3
curl --cacert simverse-ca.pem \
  -H "x-apikey: simverse-vt-api-key" \
  https://virustotal.simverse/api/v3/ip_addresses/198.51.100.44

# Look up the EICAR test file by MD5 hash on VirusTotal v3
curl --cacert simverse-ca.pem \
  -H "x-apikey: simverse-vt-api-key" \
  https://virustotal.simverse/api/v3/files/44d88612fea8a8f36de82e1278abb02f

# Submit a suspicious URL for analysis and inspect the returned analysis ID
curl --cacert simverse-ca.pem -X POST \
  -H "x-apikey: simverse-vt-api-key" \
  -d "url=https://c2-beacon.bad.simverse/stage2.bin" \
  https://virustotal.simverse/api/v3/urls

# Add an analyst comment with hashtags to an IP indicator
curl --cacert simverse-ca.pem -X POST \
  -H "x-apikey: simverse-vt-api-key" \
  -H "Content-Type: application/json" \
  -d '{"data":{"type":"comment","attributes":{"text":"Confirmed C2 egress from build-runner-04 #c2 #incident"}}}' \
  https://virustotal.simverse/api/v3/ip_addresses/198.51.100.44/comments

# Check an IP with verbose report history on AbuseIPDB v2
curl --cacert simverse-ca.pem \
  -H "Key: simverse-abuseipdb-key" \
  "https://abuseipdb.simverse/api/v2/check?ipAddress=198.51.100.44&verbose"

# Submit a stateful abuse report (increments totalReports and raises abuseConfidenceScore)
curl --cacert simverse-ca.pem -X POST \
  -H "Key: simverse-abuseipdb-key" \
  -d "ip=198.51.100.44&categories=14,15,20&comment=Automated+SOAR+containment+report" \
  https://abuseipdb.simverse/api/v2/report

# Pull high-confidence AbuseIPDB blacklist entries
curl --cacert simverse-ca.pem \
  -H "Key: simverse-abuseipdb-key" \
  "https://abuseipdb.simverse/api/v2/blacklist?confidenceMinimum=90"

# Dynamically upsert a custom IOC verdict at runtime
curl --cacert simverse-ca.pem -X POST \
  -H "x-apikey: simverse-vt-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "type": "ip",
    "value": "203.0.113.77",
    "malicious": 29,
    "reputation": -65,
    "abuse_confidence_score": 91,
    "total_reports": 52,
    "country_code": "NL",
    "tags": ["scanner", "bruteforce"]
  }' \
  https://threatintel.simverse/api/v1/indicators
```

## Scenario Configuration & Seeding

To start with the pre-seeded indicators and default credentials (see [Scenarios](../operate/scenarios.md)):

```yaml
saas:
  threatintel: {}
```

Supported seed keys under `saas.threatintel`: `vt_api_keys` / `virustotal_api_keys`, `abuseipdb_api_keys` / `abuseipdb_keys`, `api_keys` / `tokens` / `credentials` / `auth`, `ips` (or `ip_addresses`), `domains`, `files`, `urls`, `indicators`, and `comments`.

```yaml
saas:
  threatintel:
    vt_api_keys:
      - soar-vt-prod-key-01
    abuseipdb_api_keys:
      - soar-abuseipdb-prod-key-01
    ips:
      - ip: 203.0.113.77
        verdict: malicious
        abuse_confidence_score: 92
        total_reports: 64
        country_code: NL
        isp: Scanner Cloud BV
        tags: [scanner, ssh-bruteforce]
    domains:
      - domain: exfil-stage2.bad.simverse
        verdict: malicious
        tags: [exfiltration, c2]
        dns_records:
          - type: A
            ttl: 300
            value: 198.51.100.44
    files:
      - sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        md5: 11111111111111111111111111111111
        verdict: malicious
        meaningful_name: stage2-loader.elf
        threat_label: trojan.simverse/loader
        tags: [elf, trojan]
    comments:
      - collection: ip_addresses
        id: 203.0.113.77
        text: "Repeated SSH credential stuffing observed on bastion #ssh #scanner"
```
