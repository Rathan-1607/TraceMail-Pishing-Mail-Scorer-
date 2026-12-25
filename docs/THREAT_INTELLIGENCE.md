# Threat Intelligence Engine (Zero-Key Public First)

## Implementation
- Frontend adapter engine: [app/forensics/threatIntel.ts](file:///c:/Users/Rathan.R/OneDrive/Documents/phishing/app/forensics/threatIntel.ts)
- Authenticated backend proxy: [supabase/functions/threat-intel/index.ts](file:///c:/Users/Rathan.R/OneDrive/Documents/phishing/supabase/functions/threat-intel/index.ts)

## Zero-API-Key Public Providers (Default — No Registration Required)
| Provider | Indicators | Source | Cache TTL | Status |
| --- | --- | --- | --- | --- |
| **IANA RDAP Bootstrap** (`rdap`) | `domain` | `https://data.iana.org/rdap/dns.json` (`594` TLDs) | 24h | Live verified HTTP `200` |
| **RIPEstat Network Info** (`asn`) | `ip` | `https://stat.ripe.net/data/network-info/data.json` | 15m | Live verified HTTP `200` |
| **OpenPhish Community** (`openphish`) | `domain`, `url` | `https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt` (`300` URLs) | 1h | Live verified HTTP `200` (in-memory string match only; never visits URLs) |
| **Phishing Army Extended** (`phishing-army`) | `domain`, `url` | `https://phishing.army/download/phishing_army_blocklist_extended.txt` (`148,498` domains) | 6h | Live verified HTTP `200` (academic/non-commercial) |

## Optional Keyed Providers (TraceMail Works Without Them)
| Provider | Indicators | Server Secret | Status |
| --- | --- | --- | --- |
| VirusTotal v3 | `sha256`, `ip`, `domain` | `VIRUSTOTAL_API_KEY` | Optional adapter; returns `missing-api-key` if unset |
| AbuseIPDB v2 | `ip` | `ABUSEIPDB_API_KEY` | Optional adapter; returns `missing-api-key` if unset |
| AlienVault OTX | `domain`, `ip`, `url`, `sha256` | `OTX_API_KEY` | Optional adapter; returns `missing-api-key` if unset |
| URLhaus | `url`, `domain` | `URLHAUS_AUTH_KEY` | Optional adapter; returns `missing-api-key` if unset |

## Privacy & Security Controls
- **Explicit consent gate:** `consentGranted: false` returns `skipped-consent` and emits zero HTTP requests.
- **Query-parameter redaction & private-IP blocking:** Sensitive URL tokens and RFC 1918/loopback/reserved IPs never leave the device.
- **Hash-only attachments:** Raw attachment bytes never leave the device.
- **Anti-SSRF:** Edge Function strictly allowlists provider IDs and validates domain/IP/hash syntax.
- **Uncertainty:** `unknown` (not listed) is **never** reported as `clean` or verified safe.
