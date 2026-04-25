---
name: ipsearch
description: Use when given an IP address to investigate -- identifies the organization, facility, location, network infrastructure, threat level, open ports, historical DNS, and behavioral patterns behind any IPv4/IPv6 address. Triggers on "who is this IP", "look up this IP", "what can you find about this IP", IP-based lead identification, suspicious traffic analysis, or reverse IP to company.
---

# IP Address Deep Investigation

## Overview

Five-phase IP intelligence methodology that goes far beyond basic geolocation. Professional OSINT analysts know the real value is in the **organization tag**, **passive DNS history**, **certificate transparency**, and **infrastructure fingerprinting** -- not coordinates on a map.

**Core principle:** An IP address is an entry point into a web of infrastructure relationships. Every lookup should produce new pivot points. Stop when you run out of pivots, not when you get a city name.

## Companion Files

| File | Use |
|------|-----|
| `TOOLBELT.md` | Source registry, access/cost expectations, artifact contract, and tool ownership policy |

## When to Use

- IP address to investigate (website visitor, API caller, suspicious traffic, email header)
- B2B lead identification from web analytics (reverse IP to company)
- Threat assessment / incident response triage
- Verifying geographic claims from a counterparty
- Attribution of anonymous web traffic or attacks
- Infrastructure mapping of a target organization

## Core Pattern: Five-Phase Progressive Deepening

```dot
digraph ip_investigation {
    rankdir=TB;
    node [shape=box];

    phase1 [label="Phase 1: Broad Parallel Lookups\n(geo, ASN, org tag, threat flags)"];
    decision [label="What did we find?" shape=diamond];
    phase2 [label="Phase 2: Infrastructure Deep Dive\n(reverse DNS, passive DNS, certs, ports)"];
    phase3 [label="Phase 3: Entity Investigation\n(company, facility, properties)"];
    phase4 [label="Phase 4: Behavioral & Temporal Analysis\n(timestamps, activity windows, patterns)"];
    phase5 [label="Phase 5: Synthesis & Confidence Rating\n(cross-reference, report, next steps)"];

    phase0 [label="Phase 0: Liveness & Port Sweep\n(ping, nc, HTTP probes)"];
    darkhost [label="Dark Host?\n(alive but 0 open ports)" shape=diamond];

    phase0 -> darkhost;
    darkhost -> phase1 [label="ports found OR passive-only"];
    darkhost -> phase1 [label="dark host (skip port-dependent pivots)"];
    phase1 -> decision;
    decision -> phase2 [label="org tag / ASN / ISP found"];
    decision -> phase5 [label="dead end (VPN/Tor/CGNAT)"];
    phase2 -> phase3 [label="entity identified"];
    phase3 -> phase4 [label="if timestamps available"];
    phase3 -> phase5 [label="no temporal data"];
    phase4 -> phase5;
}
```

---

## Phase 0 -- Liveness & Port Sweep

Run before Phase 1. Takes 10 seconds and immediately tells you whether you're investigating a live host or a dead IP.

### 0A. Liveness Check

```bash
ping -c 3 -W 3 {IP}
```

| Result | Meaning |
|--------|---------|
| **Replies received** | Host is alive (or edge router responds on its behalf -- common behind NAT/CGNAT) |
| **100% packet loss** | Host is down, IP unallocated, or ICMP filtered. Proceed with Phase 1 anyway -- passive sources still work |

### 0B. Quick Port Sweep (Shodan Complement)

Shodan InternetDB returns "No information available" for IPs it has never scanned or that had no open ports when it last checked. When Shodan is empty, a direct sweep fills the gap:

```bash
for port in 22 80 443 3000 3389 5432 8080 8443 9090; do
  (nc -z -w 2 {IP} ${port} 2>/dev/null && echo "PORT ${port} OPEN" || echo "PORT ${port} closed") &
done
wait
```

Also try HTTP on non-standard ports (services often hide here):

```bash
for port in 80 443 3000 3001 5000 8000 8080 8443 8888 9090 10000; do
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 3 "http://{IP}:${port}/" 2>/dev/null)
  [ "$STATUS" != "000" ] && echo "HTTP ${STATUS} on port ${port}"
done
```

**HTTP 000 means connection timeout** -- the port is closed or filtered by a firewall. This is distinct from any HTTP error (403, 404, 502) which all confirm the port IS open and a service IS listening.

### 0C. Dark Host Early Detection

If ping succeeds but ALL ports return closed/filtered, you have a **dark host**. This means:
- Host is behind NAT/CGNAT (hotel WiFi, mobile carrier, corporate firewall)
- Host has a strict inbound firewall (no port forwarding configured)
- There are no externally-facing services

**Dark hosts are still investigable** -- Phase 1 passive sources (WHOIS, Shodan history, passive DNS) work without open ports. Skip to the Dark Host branch in the Phase 1 decision tree.

---

## Phase 1 -- Broad Parallel Lookups

Hit ALL of these simultaneously (parallel tool calls). Speed matters -- cast the widest net first.

Use `TOOLBELT.md` before querying paid, account-gated, or rate-limited services. The default path is free/public-source first, with account-gated sources used as enrichment.

### Tier 1: Always Hit (free, no auth, reliable)

| Source | URL Pattern | Returns |
|--------|-------------|---------|
| **db-ip.com** | `https://db-ip.com/{IP}` | **Organization tag** (richest detail), connection type, threat level, weather station |
| **ipinfo.io** | `https://ipinfo.io/{IP}/json` | Org, ASN, geo, hostname, postal code |
| **KeyCDN Geo** | `https://tools.keycdn.com/geo?host={IP}` | Provider name, coordinates, ASN |

### Tier 2: Hit in Parallel (free, may rate-limit)

| Source | URL Pattern | Returns |
|--------|-------------|---------|
| **ip-api.com** | `https://ip-api.com/json/{IP}?fields=status,message,continent,continentCode,country,countryCode,region,regionName,city,district,zip,lat,lon,timezone,offset,currency,isp,org,as,asname,reverse,mobile,proxy,hosting,query` | Mobile/proxy/hosting boolean flags, reverse DNS |
| **Shodan InternetDB** | `https://internetdb.shodan.io/{IP}` | Open ports, CVEs, CPEs, hostnames, tags. **No API key needed.** JSON response. |

### Tier 3: Hit in Parallel (may block scraping)

| Source | URL Pattern | Returns |
|--------|-------------|---------|
| **AbuseIPDB** | `https://www.abuseipdb.com/check/{IP}` | Abuse reports, confidence score, categories |
| **IPQualityScore** | `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/{IP}` | Fraud score, VPN/proxy/bot detection |
| **Scamalytics** | `https://scamalytics.com/ip/{IP}` | Fraud risk, connection type classification |
| **GreyNoise** | `https://viz.greynoise.io/ip/{IP}` | Scanner classification (benign/malicious/unknown), noise vs RIOT |

### Also Run in Parallel (WebSearch)

- `"{IP}" abuse threat intelligence report`
- `ISP/carrier name + ASN + "IP range"` (to understand the network operator)

### What to Extract from Phase 1

| Data Point | Why It Matters |
|------------|----------------|
| **Organization tag** | THE GOLD -- reveals the enterprise customer behind the ISP circuit |
| **ASN + ISP name** | Identifies the network operator and their customer base |
| **Country, city, district** | Geographic anchor for cross-referencing |
| **Connection type** | Mobile / residential / corporate / datacenter / hosting |
| **Reverse DNS (PTR)** | Often contains hostname hints (e.g., `mail.company.com`) |
| **Open ports** (Shodan) | Reveals running services -- web server? mail? SSH? IoT? |
| **Shodan "No information"** | Shodan has never seen open ports on this IP -- likely NAT'd, firewalled, or ephemeral. Run Phase 0B direct sweep to confirm. |
| **Hostnames** (Shodan) | Domains resolving to this IP |
| **Security flags** | Proxy, VPN, Tor, bot, scanner, attack source |
| **CVEs** (Shodan) | Known vulnerabilities on exposed services |
| **Abuse reports** | History of malicious activity |

---

## Phase 2 -- Infrastructure Deep Dive

Based on Phase 1 findings, pursue infrastructure relationships. This phase surfaces connections invisible to basic geo lookups.

### 2A. Organization Tag Decoding (Highest Value)

The org tag from db-ip.com or ipinfo.io often contains an enterprise customer name baked into circuit nomenclature:

```
"TheErawanGroupErawanAccorHotelMI4 by AWN"
 ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^     ^^^
 Enterprise customer name              ISP shortcode

"GOOGLE-CLOUD-PLATFORM"
 ^^^^^^^^^^^^^^^^^^^^^^
 Cloud provider (look at reverse DNS / certs for the actual tenant)

"AMAZON-02 -- Amazon.com Inc"
 ^^^^^^^^^
 AWS -- need reverse DNS or cert to identify the tenant
```

**Decode circuit identifiers:** Codes like `MI4`, `ENT`, `CORP`, `BIZ`, `GOV` in org tags often indicate:
- Circuit type (Managed Internet, Enterprise, Corporate, Business, Government)
- Location index (MI**4** = 4th location, or location on Soi **4**)
- Product tier (affects bandwidth, SLA, traceability)

### 2B. ASN & BGP Analysis

| Source | URL | Use |
|--------|-----|-----|
| **ipinfo.io ASN** | `https://ipinfo.io/AS{number}` | Network size, tags (mobile/VPN/BitTorrent), upstream/downstream, hosted domains |
| **bgp.he.net** | `https://bgp.he.net/AS{number}` | Prefixes, peers, IRR records, route info |
| **bgp.tools** | `https://bgp.tools/as/{number}` | Visual prefix map, peer relationships |
| **HackerTarget** | `https://hackertarget.com/as-ip-lookup/` | ASN to IP range mapping |

**Key signals from ASN data:**
- Total IP count (small ASN = niche operator, large = major carrier)
- Network tags: `mobile`, `vpn`, `hosting`, `education`, `government`
- Upstream provider (who does this network buy transit from?)
- Downstream count (does this network resell to others?)
- BGP incident history (hijacks, route leaks in past 12 months)

### 2C. Reverse DNS & Passive DNS

**Reverse DNS (PTR record):** The hostname assigned to this IP by its owner.
```bash
# Conceptual -- use WebFetch or dig
dig -x {IP} +short
```
PTR records often reveal: `guest-wifi.hotelname.com`, `vpn-exit-03.provider.net`, `mail.company.co.th`

**Passive DNS (historical):** Which domains have pointed to this IP over time?

| Source | URL | Notes |
|--------|-----|-------|
| **SecurityTrails** | `https://securitytrails.com/list/ip/{IP}` | Historical A records, free tier (50 queries) |
| **VirusTotal** | `https://www.virustotal.com/gui/ip-address/{IP}/relations` | Passive DNS + communicating files + URLs |
| **urlscan.io** | `https://urlscan.io/search/#ip:{IP}` | Scanned pages hosted on this IP |

**Why passive DNS matters:** An IP that currently hosts `innocentblog.com` may have previously hosted `phishing-bank-login.xyz`. History reveals intent.

### 2D. Certificate Transparency

TLS certificates issued for domains on this IP reveal the actual services running there:

| Source | URL | Notes |
|--------|-----|-------|
| **crt.sh** | `https://crt.sh/?q={IP}` | Certificates mentioning this IP (rare but valuable) |

More commonly, use hostnames found via Shodan InternetDB or reverse DNS, then pivot:
```
https://crt.sh/?q=%.hostname.com
```
This reveals subdomains, internal service names, and SAN (Subject Alternative Name) fields that expose infrastructure the owner didn't intend to publicize.

### 2E. Reverse IP (Co-Hosted Domains)

Find ALL domains hosted on the same IP:

| Source | URL | Notes |
|--------|-----|-------|
| **HackerTarget** | `https://hackertarget.com/reverse-ip-lookup/` | Free, no auth |
| **SecurityTrails** | `https://securitytrails.com/list/ip/{IP}` | Current + historical |
| **urlscan.io** | `https://urlscan.io/search/#ip:{IP}` | From scan database |

**Why this matters:** Shared hosting means co-tenancy. The other domains on the same IP often reveal the hosting customer's identity (e.g., other properties of the same company).

### 2F. Regional Internet Registry (RIR) WHOIS

Direct WHOIS from the authoritative registry:

| Region | Registry | URL |
|--------|----------|-----|
| North America | ARIN | `https://search.arin.net/rdap/?query={IP}` |
| Europe/Middle East/Central Asia | RIPE NCC | `https://apps.db.ripe.net/db-web-ui/query?searchtext={IP}` |
| Asia-Pacific | APNIC | `https://wq.apnic.net/query?searchtext={IP}` |
| Latin America | LACNIC | `https://query.milacnic.lacnic.net/search?id={IP}` |
| Africa | AFRINIC | `https://afrinic.net/whois?searchtext={IP}` |

**RIR WHOIS returns:** Network name, CIDR range, organization, abuse contact email, allocation date, and maintenance object. The **network name** (e.g., `TH-AIS-AMOEBA`) and **description** fields often contain clues not found in commercial databases.

---

## Phase 3 -- Entity Investigation

When Phase 2 identifies a company, facility, or organization, investigate the entity itself.

### Company / Organization Research (parallel)

- **Company website:** Properties, offices, locations matching the geo district
- **Stock exchange profile:** Revenue, employee count, industry (if public)
- **LinkedIn:** Company size, headquarters, key people
- **Wikipedia / Crunchbase:** Founding, ownership, subsidiaries
- **Google Maps:** Physical locations near the IP coordinates
- **Relationship to your business:** Prospect? Existing customer? Competitor? Partner?

### Facility Narrowing

Match the **geo district** from Phase 1 against the **entity's known locations** from Phase 3:

```
Phase 1 geo: Khlong Toei district, Bangkok
Phase 2 org: Erawan Group Accor Hotel
Phase 3 properties: 5 Accor hotels in Khlong Toei
Circuit ID "MI4": Sukhumvit Soi 4 campus (3 hotels share one block)
→ High confidence: Novotel/ibis Sukhumvit 4 campus WiFi guest
```

### Cloud/Hosting Provider Special Case

If org tag says AWS, GCP, Azure, DigitalOcean, etc., the IP belongs to a cloud tenant, not the provider:
1. Check **reverse DNS** -- often set by the tenant (e.g., `api.startup.io`)
2. Check **Shodan hostnames** -- domains resolving to this IP
3. Check **certificate transparency** -- certs issued for services on this IP
4. Check **urlscan.io** -- what websites have been scanned at this IP
5. The tenant is whoever operates those domains/services

---

## Phase 4 -- Behavioral & Temporal Analysis

When you have timestamps (from access logs, analytics, or repeated visits), extract behavioral intelligence.

### Timestamp Analysis

1. **Convert to local time** using the IP's timezone (Phase 1)
2. **Map activity windows:** When does this IP hit your systems?
   - Business hours (9-6 local) = likely corporate/office
   - Late night = could be personal browsing, different timezone, or automated
   - 24/7 uniform = bot/crawler/monitoring
3. **Day-of-week patterns:** Weekday-only = corporate. Weekend spikes = consumer/travel.

### Repeat Visit Analysis

- **Same IP, multiple sessions:** Someone at a fixed location (office, hotel on extended stay)
- **Same /24 subnet, rotating IPs:** DHCP rotation within same network (same building)
- **Same ASN, different subnets:** Mobile user roaming within carrier network

### Correlation Opportunities

- Cross-reference visit timestamps with **known events** (trade shows, conferences in that city)
- Check if the IP appeared around the time of a **specific email sent** (clicked a link?)
- Compare with **other IPs from the same ASN/org** hitting your systems (coordinated research?)

---

## Phase 5 -- Synthesis & Confidence Rating

### Confidence Framework

| Level | What You Know | Evidence Required |
|-------|---------------|-------------------|
| **Confirmed** | Country, ISP, ASN, connection type | Multiple sources agree |
| **High confidence** | City/district, enterprise customer (from org tag) | Org tag + geo cross-reference |
| **Medium confidence** | Specific facility, building, campus | Org tag + geo + company property list match |
| **Inference** | User type (guest, employee, traveler) | Behavioral patterns + facility type |
| **Cannot determine** | Individual person, device, nationality | NAT/CGNAT makes this impossible from IP alone |

### CGNAT / NAT Reality Check

**Carrier-Grade NAT (CGNAT):** Mobile carriers and many ISPs share a single public IP across dozens to thousands of users simultaneously. If the connection type is `mobile` or `residential` with no enterprise org tag, the IP identifies a network segment, not a person.

**Enterprise NAT:** Hotels, offices, universities route all users through one or a few public IPs. The org tag identifies the facility, but not which of the 500 hotel guests made the request.

**Only ISPs can resolve IP + timestamp to a specific subscriber,** and only with legal process (subpoena/warrant).

### Output Report Structure

```
## 1. Network Identity
| IP | ISP | ASN | Network Type | Registry | Total IPs |

## 2. Geolocation
| Country | City | District | Coordinates | Timezone |

## 3. Infrastructure
| Reverse DNS | Org Tag | Open Ports | Hostnames | Co-hosted Domains |

## 4. Organization Analysis
Who the org tag points to, company profile, specific facility, confidence level

## 5. Security Assessment
| Proxy/VPN | Tor | Bot | Scanner | Threat Level | Abuse Reports | CVEs |

## 6. Behavioral Patterns (if timestamps available)
Activity windows, visit frequency, temporal correlation

## 7. Synthesis
- What the IP confirms (high confidence)
- What it suggests (inference)
- What it cannot tell you (be explicit about limits)
- Actionable next steps for the user's context
```

---

## Pivot Techniques Cheat Sheet

When one lookup reveals new data, pivot to expand the investigation:

| Found This | Pivot To |
|------------|----------|
| **Org tag with company name** | Company website, LinkedIn, stock exchange, Google Maps |
| **ASN number** | ipinfo.io/AS{n}, bgp.he.net/AS{n} for network topology |
| **Hostname (PTR/Shodan)** | crt.sh for cert history, SecurityTrails for DNS history |
| **Domain on this IP** | WHOIS for registrant, reverse WHOIS for other domains by same owner |
| **Shared nameserver** | Reverse NS lookup to find all domains on same nameserver cluster |
| **Email in WHOIS** | Reverse WHOIS to find all domains registered with that email |
| **Open port 443 (HTTPS)** | Certificate details reveal organization name and SAN domains |
| **MX record** | Shared mail infrastructure links unrelated-looking domains |
| **Cloud provider org tag** | Reverse DNS + certs + urlscan to identify the actual tenant |
| **Abuse reports** | AbuseIPDB categories reveal attack type (brute force, spam, DDoS) |

---

## Source Priority & Reliability

| Priority | Source | Access | Reliability | Best Signal |
|----------|--------|--------|-------------|-------------|
| 1 | **db-ip.com** | Freemium | High | Richest org tag, connection type, threat level |
| 2 | **ipinfo.io/json** | Freemium | High | Clean JSON, ASN, org, hostname |
| 3 | **Shodan InternetDB** | Free public API | High | Open ports, CVEs, hostnames -- no API key |
| 4 | **ip-api.com** | Free non-commercial / paid pro | High | Mobile/proxy/hosting flags (note: 403s WebFetch sometimes) |
| 5 | **RIR WHOIS/RDAP** (ARIN/RIPE/APNIC) | Free public | Authoritative | Network name, CIDR, abuse contact, allocation date |
| 6 | **bgp.he.net** | Free public | High | ASN topology, prefix list, peer relationships |
| 7 | **SecurityTrails** | Account/freemium | High | Passive DNS, historical A records |
| 8 | **AbuseIPDB** | Freemium | Medium | Abuse history (scrape often blocked) |
| 9 | **GreyNoise** | Freemium | Medium | Scanner/noise classification |
| 10 | **KeyCDN Geo** | Free public tool | Medium | Coordinates, provider name |
| 11 | **urlscan.io** | Freemium | Medium | Hosted websites, network requests |
| 12 | **crt.sh** | Free public | Medium | Certificate history, subdomain discovery |
| 13 | **VirusTotal** | Freemium | Medium | Passive DNS + malware associations |
| 14 | **IPQualityScore** | Freemium | Low | Fraud score (usually blocks automated fetches) |
| 15 | **Scamalytics** | Freemium | Low | Fraud risk (usually blocks automated fetches) |

---

## Common Mistakes

| Mistake | Fix |
|---------|-----|
| Stopping at geolocation ("Bangkok, Thailand") | Always chase the **org tag** -- 10x more valuable than coordinates |
| Running lookups sequentially | Phase 1 sources are independent -- parallel tool calls save minutes |
| Trusting coordinates as exact location | IP geo resolves to ISP hub / cell tower area, not the user's chair |
| Ignoring Shodan InternetDB | Free, no auth, returns open ports + CVEs + hostnames in JSON |
| Skipping reverse DNS / passive DNS | PTR records and historical DNS reveal service names and past tenants |
| Not checking certificate transparency | Certs expose internal hostnames and SAN entries the owner didn't publicize |
| Ignoring circuit identifiers in org tags | Codes like MI4, ENT, CORP, BIZ reveal circuit type and sometimes location |
| Treating mobile carrier IP as untraceable | Enterprise circuits (hotel WiFi, corporate campus) have detailed org tags |
| Treating cloud provider as the end answer | AWS/GCP/Azure org tags mean "hosted here" -- pivot via reverse DNS and certs to find the tenant |
| Presenting inference as confirmed fact | Always separate "confirmed" from "inference" -- NAT means you can't ID individuals |
| Not considering CGNAT | Mobile/residential IPs may be shared by thousands of users simultaneously |
| Forgetting to check the RIR directly | ARIN/RIPE/APNIC WHOIS has network names and descriptions not in commercial DBs |
| Giving up on dark hosts (alive, 0 open ports) | WHOIS, passive DNS, and Shodan history still work. Org tag + CIDR range + ping RTT often identify the facility. See Dark Host Handling below |
| Treating Shodan "No information" as no data | It IS data -- it means the IP has never had publicly visible services. Combined with a live ping, this strongly indicates NAT/firewall |
| Confusing HTTP 000 with a server error | HTTP 000 = curl connection timeout (port closed/filtered). Any real HTTP code (even 403/500) confirms a live service |
| Skipping ping before deep probing | 10-second ping test immediately separates "dark host behind firewall" from "unallocated IP" -- saves minutes of fruitless probing |

---

## Dark Host Handling

A **dark host** is an IP that responds to ICMP ping but has zero open TCP ports from the internet. This is common for:

| Scenario | Typical WHOIS Signals |
|----------|----------------------|
| **Hotel/corporate WiFi** | Org tag contains hotel chain, `MI`/`ENT`/`CORP` circuit ID |
| **Mobile carrier CGNAT** | Large CIDR (/16-/20), carrier name in org, `mobile` tag on ASN |
| **Residential broadband behind NAT** | ISP name in org, small CIDR (/27-/29), no enterprise tag |
| **Well-firewalled server** | Cloud provider or datacenter org tag, but all ports filtered |

### What you CAN still determine for a dark host

1. **WHOIS org tag + netname** -- identifies the facility/ISP (often the richest signal)
2. **CIDR range size** -- /27 (32 IPs) for a hotel is very different from /16 (65K IPs) for a mobile carrier
3. **Ping RTT** -- rough geographic distance (40ms from SGP = Southeast Asia, 200ms = likely intercontinental)
4. **Passive DNS history** -- domains that previously pointed here (SecurityTrails, VirusTotal)
5. **Shodan historical data** -- ports that WERE open in the past (requires Shodan paid for history)
6. **Neighboring IPs in the CIDR** -- probe siblings in the /27 or /28 to see if any have open ports (may reveal the network's purpose)

### What you CANNOT determine

- Which device behind the NAT made a specific request
- Whether this is a guest, employee, or resident
- The individual user (only ISP + legal process can resolve IP + timestamp to subscriber)

### Dark Host Report Template Addition

When synthesizing a dark host, include this section:

```
## Dark Host Assessment
| Property | Value |
|----------|-------|
| Host alive (ICMP) | Yes / No |
| Open TCP ports | 0 (all filtered) |
| Ping RTT | {N}ms (suggests {region}) |
| Classification | NAT'd hotel WiFi / Mobile CGNAT / Firewalled server / Residential |
| What this IP identifies | The edge router of {facility}, not an individual device |
| Shodan history | "No information" = never had public services / {historical ports} |
```
