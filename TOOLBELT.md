# IP Search Toolbelt

This file turns the IP investigation workflow into deterministic lanes with
clear source priority, cost expectations, and artifact ownership. The default
path should work without paid credentials; paid or account-gated services are
optional enrichment.

## Local Commands

| Tool | Phase | Purpose | Required |
|------|-------|---------|----------|
| `ping` | 0 | Liveness and rough latency | Yes |
| `nc` | 0 | Quick TCP reachability on common ports | Yes |
| `curl` | 0-2 | HTTP probes and JSON source fetches | Yes |
| `dig` | 2 | Reverse DNS and DNS pivots | Yes |
| `nmap` | 0-2 | Service confirmation when ports are open | Optional |
| `whois` | 2 | RIR fallback when RDAP pages are unavailable | Optional |

## Source Registry

| Source | Phase | Access | Best Signal | Notes |
|--------|-------|--------|-------------|-------|
| DB-IP | 1 | Freemium | Org tag, connection type | Free lookup is enough for manual use; API/data products are paid |
| IPinfo | 1-2 | Freemium | ASN, org, hostname, geo | Lite/free data is useful; richer tiers are paid |
| KeyCDN Geo | 1 | Free public tool | Geo/provider cross-check | Lookup UI, not a primary authority |
| ip-api.com | 1 | Free non-commercial / paid pro | Mobile/proxy/hosting flags | Respect usage limits and commercial restrictions |
| Shodan InternetDB | 1-2 | Free public API | Open ports, CVEs, hostnames | No key for current InternetDB lookups |
| AbuseIPDB | 1 | Freemium | Abuse categories and confidence | Web UI may block automation; API tiers vary |
| IPQualityScore | 1 | Freemium | Fraud, proxy, VPN signals | Treat as secondary due to blocking and scoring opacity |
| Scamalytics | 1 | Freemium | Fraud-risk classification | Treat as secondary |
| GreyNoise | 1 | Freemium | Internet scanner/noise classification | Community access is limited |
| RIR RDAP/WHOIS | 2 | Free public | Allocation, netname, abuse contact | Authoritative for registry ownership |
| bgp.he.net / bgp.tools | 2 | Free public | Prefixes and peer topology | Good ASN context |
| SecurityTrails | 2 | Account/freemium | Passive DNS and co-hosting | Optional enrichment |
| VirusTotal | 2 | Freemium | Passive DNS and malware relations | Community access is quota-limited |
| urlscan.io | 2 | Freemium | Scanned pages and domains | Public scans may expose what you query |
| crt.sh | 2 | Free public | Certificate transparency | Use hostnames from PTR/Shodan as pivots |
| HackerTarget | 2 | Free public / paid API | Reverse IP and ASN lookup | Useful fallback for quick pivots |

## Artifact Contract

When the investigation is more than a one-off answer, keep raw evidence and the
synthesis separate:

```text
ipsearch/{ip}/phase0-liveness.txt
ipsearch/{ip}/phase1-sources.json
ipsearch/{ip}/phase2-infrastructure.md
ipsearch/{ip}/phase3-entity.md
ipsearch/{ip}/phase4-behavior.md
ipsearch/{ip}/report.md
```

If the IP comes from another engagement, write artifacts under that engagement
instead:

```text
artifacts/ip-attribution/{ip}/
```

## Tool Policy

| Tool Class | Parallel Safe | Shared State | Owner |
|------------|---------------|--------------|-------|
| Local passive commands (`dig`, `whois`) | Yes | None | Any agent |
| Web JSON lookups (`ipinfo`, InternetDB, RDAP) | Yes | Quotas/rate limits | Main or one assigned agent |
| Account-gated services | Cautious | API quota/account state | Main agent |
| Direct port probes | Cautious | Target-visible traffic | Main agent unless explicitly delegated |
| Entity research | Yes | None | Any agent |

Prefer passive and public-source lookups first. Direct port probes create target
traffic and should match the user's authorization context.

## Confidence Labels

Use these exact labels in reports:

| Label | Meaning |
|-------|---------|
| Confirmed | Multiple authoritative or high-quality sources agree |
| High confidence | Strong org/facility evidence, but not registry-confirmed |
| Medium confidence | Plausible facility or tenant based on cross-reference |
| Inference | Behavioral or contextual interpretation |
| Cannot determine | NAT/CGNAT or missing evidence prevents a claim |

Never promote a person, device, or subscriber identity beyond `Cannot determine`
from IP data alone.
