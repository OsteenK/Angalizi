"""Vulnerability extraction from nmap output and NVD enrichment."""

import re
import time
from typing import Optional

import requests
from rich.console import Console
from rich.table import Table

from .models import Port, ScanResult, Severity, Vulnerability

console = Console()

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_PATTERN = re.compile(r"(CVE-\d{4}-\d+)")
CVSS_PATTERN = re.compile(r"(\d+\.\d+)\s+https?://vulners\.com")


def extract_vulns_from_xml(result: ScanResult):
    """Parse vulners NSE script output from stored XML elements."""
    for host in result.hosts:
        for port in host.ports:
            script_elements = getattr(port, "_script_elements", [])
            seen_cves = set()

            for script in script_elements:
                script_id = script.get("id", "")
                output = script.get("output", "")

                if script_id == "vulners":
                    _parse_vulners_output(port, output, seen_cves)
                elif script_id in ("vuln", "vulscan"):
                    _parse_generic_vuln_output(port, output, seen_cves)
                else:
                    # Check any script output for CVE references
                    _parse_generic_vuln_output(port, output, seen_cves)

            # Also parse from table elements (vulners uses nested tables)
            for script in script_elements:
                if script.get("id") == "vulners":
                    for table in script.findall(".//table"):
                        _parse_vulners_table(port, table, seen_cves)

            # Clean up stored elements
            if hasattr(port, "_script_elements"):
                del port._script_elements


def _parse_vulners_output(port: Port, output: str, seen: set):
    """Parse vulners text output for CVE IDs and CVSS scores."""
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue

        cve_match = CVE_PATTERN.search(line)
        if cve_match:
            cve_id = cve_match.group(1)
            if cve_id in seen:
                continue

            # Extract CVSS score — vulners format: "CVE-XXXX-XXXXX  7.5  https://vulners.com/..."
            cvss = 0.0
            parts = line.split()
            for i, part in enumerate(parts):
                try:
                    score = float(part)
                    if 0.0 <= score <= 10.0:
                        cvss = score
                        break
                except ValueError:
                    continue

            seen.add(cve_id)
            port.vulnerabilities.append(Vulnerability(cve_id=cve_id, cvss=cvss))


def _parse_vulners_table(port: Port, table, seen: set):
    """Parse vulners XML table elements."""
    for elem in table.findall("elem"):
        key = elem.get("key", "")
        text = elem.text or ""

        if key == "id" or key == "":
            cve_match = CVE_PATTERN.search(text)
            if cve_match:
                cve_id = cve_match.group(1)
                if cve_id not in seen:
                    seen.add(cve_id)
                    # Look for CVSS in sibling elements
                    cvss = 0.0
                    parent = table
                    for sibling in parent.findall("elem"):
                        if sibling.get("key") == "cvss":
                            try:
                                cvss = float(sibling.text or "0")
                            except ValueError:
                                pass
                    port.vulnerabilities.append(
                        Vulnerability(cve_id=cve_id, cvss=cvss)
                    )


def _parse_generic_vuln_output(port: Port, output: str, seen: set):
    """Parse generic script output for CVE references."""
    for match in CVE_PATTERN.finditer(output):
        cve_id = match.group(1)
        if cve_id not in seen:
            seen.add(cve_id)
            port.vulnerabilities.append(Vulnerability(cve_id=cve_id, cvss=0.0))


def enrich_from_nvd(result: ScanResult, max_lookups: int = 20):
    """Query NVD API 2.0 for CVE descriptions. Rate-limited."""
    all_vulns = [
        v for h in result.hosts for p in h.ports for v in p.vulnerabilities
    ]
    # Only look up CVEs missing descriptions
    to_lookup = [v for v in all_vulns if not v.description and v.cve_id.startswith("CVE-")][:max_lookups]

    if not to_lookup:
        return

    console.print(f"[dim]Enriching {len(to_lookup)} CVE(s) from NVD...[/dim]")

    for vuln in to_lookup:
        try:
            resp = requests.get(
                NVD_API_URL,
                params={"cveId": vuln.cve_id},
                timeout=10,
                headers={"User-Agent": "Angalizi/0.1.0"},
            )
            if resp.status_code == 200:
                data = resp.json()
                vulns_list = data.get("vulnerabilities", [])
                if vulns_list:
                    cve_data = vulns_list[0].get("cve", {})

                    # Get description
                    for desc in cve_data.get("descriptions", []):
                        if desc.get("lang") == "en":
                            vuln.description = desc.get("value", "")
                            break

                    # Update CVSS if we didn't have it
                    if vuln.cvss == 0.0:
                        metrics = cve_data.get("metrics", {})
                        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                            metric_list = metrics.get(key, [])
                            if metric_list:
                                cvss_data = metric_list[0].get("cvssData", {})
                                score = cvss_data.get("baseScore", 0.0)
                                if score > 0:
                                    vuln.cvss = score
                                    vuln.severity = Severity.from_cvss(score)
                                    break

            # NVD rate limit: ~5 requests per 30 seconds without API key
            time.sleep(6)

        except (requests.RequestException, ValueError, KeyError):
            continue


def print_vuln_table(result: ScanResult):
    """Print vulnerability table sorted by CVSS severity."""
    all_vulns = []
    for host in result.hosts:
        for port in host.ports:
            for vuln in port.vulnerabilities:
                all_vulns.append((host.ip, port, vuln))

    if not all_vulns:
        return

    # Sort by CVSS descending
    all_vulns.sort(key=lambda x: x[2].cvss, reverse=True)

    table = Table(
        title="Vulnerabilities Detected",
        title_style="bold red",
        border_style="red",
        show_lines=True,
    )
    table.add_column("CVE ID", style="bold")
    table.add_column("CVSS", justify="center")
    table.add_column("Severity", justify="center")
    table.add_column("Port/Service")
    table.add_column("Description", max_width=50)

    for host_ip, port, vuln in all_vulns:
        sev = vuln.severity
        cvss_str = f"{vuln.cvss:.1f}" if vuln.cvss > 0 else "N/A"
        desc = vuln.description[:100] + "..." if len(vuln.description) > 100 else vuln.description
        if not desc:
            desc = vuln.url or "-"

        table.add_row(
            vuln.cve_id,
            f"[{sev.color}]{cvss_str}[/{sev.color}]",
            f"[{sev.color}]{sev.value.upper()}[/{sev.color}]",
            f"{port.number}/{port.protocol} ({port.service})",
            desc,
        )

    console.print()
    console.print(table)

    # Summary counts by severity
    counts = {}
    for _, _, v in all_vulns:
        sev = v.severity
        counts[sev] = counts.get(sev, 0) + 1

    parts = []
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        if sev in counts:
            parts.append(f"[{sev.color}]{sev.value.upper()}: {counts[sev]}[/{sev.color}]")
    if parts:
        console.print(f"\n  Vulnerability Summary: {' | '.join(parts)}")
