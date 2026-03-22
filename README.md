# Angalizi

**Network Vulnerability Scanner** — *Swahili for "watchman"*

A Python CLI tool that scans networks, detects vulnerabilities (CVEs), and provides actionable remediation advice. Built on top of nmap with Rich terminal output.

```
     _                    _ _     _
    / \   _ __   __ _  __ _| (_)___(_)
   / _ \ | '_ \ / _` |/ _` | | |_  / |
  / ___ \| | | | (_| | (_| | | |/ /| |
 /_/   \_\_| |_|\__, |\__,_|_|_/___|_|
                |___/
  Network Vulnerability Scanner v0.1.0
```

## What It Does

Angalizi runs a 3-stage pipeline on any target you point it at:

1. **Scan** — Discovers hosts and open ports using nmap, detects running services and versions
2. **Detect** — Extracts CVE vulnerabilities from nmap's vulners NSE script output with CVSS severity scores
3. **Advise** — Maps detected CVEs and services to a local remediation database with prioritized fix steps

## How It Differs From Netcheck

| | Angalizi | Netcheck |
|---|---|---|
| **Language** | Python | Bash |
| **Purpose** | Vulnerability scanning (CVEs, CVSS scores, fix advice) | Network diagnostics (interface health, WiFi, ARP spoofing) |
| **Engine** | nmap + vulners NSE | Direct system commands |
| **Output** | Severity-colored tables, JSON export | Colored terminal output |
| **Scope** | Scan any target (IP, CIDR, hostname) | Local machine diagnostics |

## Features

- **4 Scan Profiles** — Quick, Standard, Deep, and Stealth with conservative timing defaults
- **Vulnerability Detection** — Parses nmap vulners NSE script output for CVEs with CVSS scores
- **NVD Enrichment** — Optional CVE description lookup via NIST NVD API 2.0
- **Remediation Engine** — Local YAML database mapping CVEs and services to fix steps, grouped by effort level (Quick Wins / Moderate / Architecture Changes)
- **Rich Terminal Output** — Severity-colored vulnerability tables, host/port tables, scan summaries
- **JSON Export** — Full scan results exportable for reporting or integration
- **Legal Safeguards** — Mandatory authorization gate before every scan, audit logging, conservative defaults

## Requirements

- **Python** 3.10+
- **nmap** 7.x with NSE scripts (the `vulners` script is included with standard nmap installs)

Verify nmap is installed:

```bash
nmap --version
# Nmap version 7.94SVN
```

## Installation

```bash
git clone git@github.com:OsteenK/Angalizi.git
cd Angalizi
pip install -e .
```

Verify installation:

```bash
angalizi --version
# angalizi 0.1.0
```

## Usage

### Scan a Target

```bash
# Standard scan — service detection + vulners vulnerability scripts
angalizi scan 192.168.100.1

# Quick scan — top 100 ports, fast service detection
angalizi scan 192.168.100.0/24 -P quick

# Deep scan — OS detection, default scripts, full vuln scanning (needs sudo for -O)
sudo angalizi scan 192.168.100.1 -P deep

# Stealth scan — rate-limited, evasive, slower but quieter
angalizi scan 192.168.100.1 -P stealth

# Scan specific ports only
angalizi scan 192.168.100.1 -p 22,80,443

# Scan a port range
angalizi scan 192.168.100.1 -p 1-1000
```

### Discover Hosts

```bash
# Ping sweep — find live hosts on a subnet
angalizi discover 192.168.100.0/24
```

### Export Results

```bash
# Export full scan results to JSON
angalizi scan 192.168.100.1 -o results.json
```

The JSON output includes all hosts, ports, services, versions, and detected CVEs with CVSS scores:

```json
{
  "target": "127.0.0.1",
  "profile": "standard",
  "hosts": [
    {
      "ip": "127.0.0.1",
      "hostname": "localhost",
      "state": "up",
      "ports": [
        {
          "number": 22,
          "service": "ssh",
          "version": "OpenSSH 9.6p1 Ubuntu 3ubuntu13.15",
          "vulnerabilities": [
            {
              "cve_id": "CVE-2024-6387",
              "cvss": 8.1,
              "severity": "high",
              "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"
            }
          ]
        }
      ]
    }
  ]
}
```

### Enrich CVEs With NVD Descriptions

```bash
# Query NIST NVD API 2.0 for CVE descriptions (rate-limited, slower)
angalizi scan 192.168.100.1 --nvd
```

This adds human-readable descriptions to each CVE in the vulnerability table. Rate-limited to ~5 requests per 30 seconds (NVD public API limit).

### List Scan Profiles

```bash
angalizi profiles
```

### Automation Mode

```bash
# Skip the interactive "I CONFIRM" consent prompt
angalizi scan 192.168.100.1 --accept-responsibility
```

The `--accept-responsibility` flag bypasses the interactive legal disclaimer but still logs consent to the audit trail.

## Scan Profiles

| Profile | Nmap Args | Description | Use Case |
|---------|-----------|-------------|----------|
| `quick` | `-sV -T3 -F --top-ports 100` | Fast top-100 port scan with service detection | Quick reconnaissance |
| `standard` | `-sV -T3 --script vulners` | Full port scan + vulners vulnerability scripts | Default — balanced scan |
| `deep` | `-sV -sC -T3 --script vulners,vuln -O` | OS detection, default scripts, comprehensive vuln scanning | Thorough assessment (needs sudo) |
| `stealth` | `-sV -T2 --scan-delay 500ms --max-rate 50 --script vulners` | Rate-limited evasive scan with vulnerability scripts | Scan without triggering IDS/IPS |

All profiles use `-T3` (normal) or slower. Angalizi never uses `-T4` or `-T5` aggressive timing.

## Vulnerability Detection

Angalizi leverages nmap's **vulners NSE script** for vulnerability detection. The pipeline:

1. nmap runs with `--script vulners`
2. vulners detects service versions and extracts CPE identifiers
3. The script queries the Vulners.com vulnerability database
4. Returns CVE IDs with CVSS scores in nmap's XML output
5. Angalizi parses the XML and displays severity-colored results

### Severity Levels (CVSS v3.x)

| CVSS Score | Severity | Color |
|------------|----------|-------|
| 9.0 - 10.0 | **CRITICAL** | Bold Red |
| 7.0 - 8.9 | **HIGH** | Red |
| 4.0 - 6.9 | **MEDIUM** | Yellow |
| 0.1 - 3.9 | **LOW** | Green |
| 0.0 | **INFO** | Dim |

## Remediation Engine

When vulnerabilities are detected, Angalizi maps them against a local YAML database (`data/remediation.yml`) and outputs fix steps grouped by effort level:

### Quick Wins
Fixes that can be applied immediately — package updates, config changes, service restarts. Minimal risk.

### Moderate Effort
Fixes that require testing, potential downtime, or coordination — service hardening, access control changes.

### Architecture Changes
Fixes that require redesigning how a service is deployed — replacing protocols (FTP → SFTP), restructuring network access.

### Covered CVEs

The remediation database includes specific fixes for:
- **CVE-2024-6387** — regreSSHion (OpenSSH RCE)
- **CVE-2025-26465** — OpenSSH VerifyHostKeyDNS Bypass
- **CVE-2024-0567** — GnuTLS Certificate Verification Bypass
- **CVE-2023-44487** — HTTP/2 Rapid Reset Attack
- **CVE-2023-25690** — Apache HTTP Request Smuggling
- **CVE-2023-5678** — OpenSSL DH Key Generation
- **CVE-2021-44228** — Log4Shell (Log4j RCE)

### Covered Services

Generic hardening advice for: OpenSSH, Apache, Nginx, MySQL/MariaDB, PostgreSQL, FTP, DNS, RDP, SMB

You can extend the database by editing `data/remediation.yml`.

## Project Structure

```
Angalizi/
├── angalizi/
│   ├── __init__.py          # Version metadata
│   ├── cli.py               # Typer CLI entry point (scan, discover, profiles)
│   ├── legal.py             # Legal disclaimer, consent gate, audit logging
│   ├── models.py            # Dataclasses: Host, Port, Vulnerability, ScanResult
│   ├── scanner.py           # Nmap wrapper — runs scans, parses XML output
│   ├── vulns.py             # CVE extraction from vulners NSE + NVD API enrichment
│   └── remediation.py       # Maps CVEs/services → fix steps from YAML database
├── data/
│   └── remediation.yml      # Local remediation database (CVE → fix steps)
├── pyproject.toml            # Project config with entry point
├── requirements.txt          # Python dependencies
└── README.md
```

## Legal and Ethical Use

Angalizi enforces legal safeguards at every level:

### Authorization Gate
Before any scan executes, Angalizi displays a legal disclaimer citing:
- **Kenya** — Computer Misuse and Cybercrimes Act 2018, Sections 14-16
- **USA** — Computer Fraud and Abuse Act (CFAA), 18 U.S.C. § 1030
- **EU** — Directive 2013/40/EU
- **UK** — Computer Misuse Act 1990

The user must type **"I CONFIRM"** to proceed. This cannot be skipped (except via `--accept-responsibility` for automation, which still logs consent).

### Audit Trail
Every consent decision — accepted or declined, interactive or automated — is logged to:

```
~/.angalizi/consent.log
```

Each entry records: timestamp (UTC), decision, mode, target, and system user.

```
[2026-03-22T20:34:51.906820+00:00] ACCEPTED (automated) target=127.0.0.1 user=x
[2026-03-22T20:35:32.296186+00:00] ACCEPTED (automated) target=192.168.100.0/24 user=x
```

### Conservative Defaults
- All scan profiles use `-T3` (normal) or `-T2` (polite) timing — never aggressive
- No automatic host discovery or network sweeps without explicit user action
- Stealth profile includes `--scan-delay 500ms` and `--max-rate 50`

## Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| [Typer](https://typer.tiangolo.com/) | >=0.9.0 | CLI framework |
| [Rich](https://rich.readthedocs.io/) | >=13.0.0 | Terminal formatting and tables |
| [Requests](https://docs.python-requests.org/) | >=2.28.0 | NVD API queries |
| [PyYAML](https://pyyaml.org/) | >=6.0 | Remediation database parsing |
| [python-nmap](https://pypi.org/project/python-nmap/) | >=0.7.1 | Nmap integration |

## Roadmap (Phase 4)

- HTML report export via Jinja2
- Scan history stored in SQLite (`~/.angalizi/history.db`)
- `--targets-file` for batch scanning from a file
- `--fix` mode — generates a remediation shell script (non-destructive, review before running)
- `angalizi history --compare` — diff two scans to track remediation progress

## License

MIT
