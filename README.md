# Angalizi

**Network Vulnerability Scanner** — Swahili for "watchman"

A Python CLI tool that scans networks, detects vulnerabilities (CVEs), and provides actionable remediation advice.

## Features

- **Port Scanning** — 4 scan profiles (quick, standard, deep, stealth) powered by nmap
- **Vulnerability Detection** — Parses nmap vulners NSE script output for CVEs with CVSS scores
- **NVD Enrichment** — Optional CVE description lookup via NVD API 2.0
- **Remediation Engine** — Maps CVEs and services to fix steps, grouped by effort level
- **Rich Output** — Severity-colored tables, scan summaries, and JSON export
- **Legal Safeguards** — Authorization gate, audit logging, conservative scan defaults

## Requirements

- Python 3.10+
- nmap 7.x with NSE scripts (vulners)

## Installation

```bash
git clone git@github.com:OsteenK/Angalizi.git
cd Angalizi
pip install -e .
```

## Usage

```bash
# Standard scan (service detection + vulnerability scripts)
angalizi scan 192.168.100.1

# Quick scan — top 100 ports
angalizi scan 192.168.100.0/24 -P quick

# Deep scan — OS detection, default scripts, vuln scanning
sudo angalizi scan 192.168.100.1 -P deep

# Scan specific ports
angalizi scan 192.168.100.1 -p 22,80,443

# Host discovery (ping sweep)
angalizi discover 192.168.100.0/24

# Export results to JSON
angalizi scan 192.168.100.1 -o results.json

# Enrich CVEs with NVD descriptions
angalizi scan 192.168.100.1 --nvd

# List scan profiles
angalizi profiles

# Skip interactive consent prompt (for automation)
angalizi scan 192.168.100.1 --accept-responsibility
```

## Scan Profiles

| Profile | Description | Speed |
|---------|-------------|-------|
| `quick` | Top 100 ports, service detection | Fast |
| `standard` | All ports, service detection + vulners | Normal |
| `deep` | OS detection, default + vuln scripts | Slow |
| `stealth` | Rate-limited, evasive scan | Very slow |

## Legal

Angalizi includes a mandatory authorization gate before every scan. Users must type "I CONFIRM" to accept responsibility. All consent decisions are logged to `~/.angalizi/consent.log`.

**Only scan networks you own or have explicit written authorization to test.**

## License

MIT
