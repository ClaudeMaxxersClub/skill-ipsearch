# skill-ipsearch

**IP Address Deep Investigation** skill for [Claude Code](https://claude.ai/code).

Five-phase progressive OSINT methodology that goes far beyond basic geolocation. Identifies the organization, facility, location, network infrastructure, threat level, open ports, historical DNS, and behavioral patterns behind any IPv4/IPv6 address.

## Install

Copy `SKILL.md` into your Claude Code skills directory:

```bash
mkdir -p ~/.claude/skills/ipsearch
cp SKILL.md ~/.claude/skills/ipsearch/SKILL.md
```

Then register it in your Claude Code settings or CLAUDE.md.

## Usage

Invoke via `/ipsearch` in Claude Code, or trigger naturally with prompts like:

- "Who is this IP: 203.0.113.42"
- "Look up this IP address"
- "What can you find about 198.51.100.1"
- "Suspicious traffic from this IP"

## What It Does

| Phase | Description |
|-------|-------------|
| **Phase 0** | Liveness check & port sweep |
| **Phase 1** | Broad parallel lookups (geo, ASN, org tag, threat flags) |
| **Phase 2** | Infrastructure deep dive (reverse DNS, passive DNS, certs, ports) |
| **Phase 3** | Entity investigation (company, facility, properties) |
| **Phase 4** | Behavioral & temporal analysis (timestamps, activity windows) |
| **Phase 5** | Synthesis & confidence rating |

## Data Sources

Uses 15+ OSINT sources including db-ip.com, ipinfo.io, Shodan InternetDB, AbuseIPDB, SecurityTrails, VirusTotal, crt.sh, and regional RIR WHOIS databases. The default path uses free/public lookups first; several enrichment sources are freemium, quota-limited, or account-gated. See `TOOLBELT.md` for access notes and artifact structure.

## Structure

| File | Purpose |
|------|---------|
| `SKILL.md` | Investigation methodology and report guidance |
| `TOOLBELT.md` | Source registry, access/cost expectations, local commands, artifact contract |

## License

MIT

---

Part of the [ClaudeMaxxersClub](https://github.com/ClaudeMaxxersClub) skill collective.
