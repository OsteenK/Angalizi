"""Remediation engine — maps CVEs and services to fix steps."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import yaml
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from .models import Port, PortState, ScanResult, Severity, Vulnerability

console = Console()

DATA_DIR = Path(__file__).parent.parent / "data"
REMEDIATION_FILE = DATA_DIR / "remediation.yml"


def load_remediation_db() -> dict:
    """Load the local remediation YAML database."""
    if not REMEDIATION_FILE.exists():
        return {}
    with open(REMEDIATION_FILE) as f:
        return yaml.safe_load(f) or {}


def find_remediation(port: Port, vuln: Optional[Vulnerability], db: dict) -> Optional[dict]:
    """Find remediation advice for a CVE or service.

    Checks in order:
    1. Exact CVE match
    2. Service-level generic advice
    """
    # Check specific CVE
    if vuln:
        cve_db = db.get("cves", {})
        if vuln.cve_id in cve_db:
            return cve_db[vuln.cve_id]

    # Check service-level advice
    service_db = db.get("services", {})
    service_name = port.service.lower()

    # Try exact match, then common aliases
    for key in (service_name, _normalize_service(service_name)):
        if key in service_db:
            return service_db[key]

    return None


def _normalize_service(name: str) -> str:
    """Normalize service name to match remediation DB keys."""
    aliases = {
        "ssh": "openssh",
        "http": "apache",
        "http-proxy": "nginx",
        "https": "apache",
        "mysql": "mysql",
        "mariadb": "mysql",
        "postgresql": "postgresql",
        "ftp": "ftp",
        "domain": "dns",
        "ms-wbt-server": "rdp",
        "microsoft-ds": "smb",
        "netbios-ssn": "smb",
    }
    return aliases.get(name, name)


def print_remediation_report(result: ScanResult):
    """Print remediation report grouped by effort level."""
    db = load_remediation_db()
    if not db:
        console.print("[dim]No remediation database found.[/dim]")
        return

    quick_wins = []
    moderate = []
    architecture = []

    seen_cve = set()
    seen_service = set()

    for host in result.hosts:
        for port in host.ports:
            if port.vulnerabilities:
                has_cve_fix = False
                for vuln in port.vulnerabilities:
                    key = (vuln.cve_id, port.number)
                    if key in seen_cve:
                        continue
                    seen_cve.add(key)

                    fix = find_remediation(port, vuln, db)
                    if fix:
                        # Only add if this is a CVE-specific fix (not service fallback)
                        cve_db = db.get("cves", {})
                        if vuln.cve_id in cve_db:
                            has_cve_fix = True
                            entry = {
                                "title": fix.get("title", vuln.cve_id),
                                "cvss": vuln.cvss,
                                "severity": vuln.severity,
                                "port": f"{port.number}/{port.protocol}",
                                "service": port.service,
                                "steps": fix.get("steps", []),
                            }
                            effort = fix.get("effort", "moderate")
                            if effort == "quick_win":
                                quick_wins.append(entry)
                            elif effort == "architecture":
                                architecture.append(entry)
                            else:
                                moderate.append(entry)

                # Add service-level advice once per port (regardless of CVE count)
                svc_key = (port.service, port.number)
                if svc_key not in seen_service:
                    seen_service.add(svc_key)
                    svc_fix = find_remediation(port, None, db)
                    if svc_fix:
                        entry = {
                            "title": svc_fix.get("title", f"{port.service} hardening"),
                            "cvss": max((v.cvss for v in port.vulnerabilities), default=0.0),
                            "severity": Severity.from_cvss(max((v.cvss for v in port.vulnerabilities), default=0.0)),
                            "port": f"{port.number}/{port.protocol}",
                            "service": port.service,
                            "steps": svc_fix.get("steps", []),
                        }
                        effort = svc_fix.get("effort", "moderate")
                        if effort == "quick_win":
                            quick_wins.append(entry)
                        elif effort == "architecture":
                            architecture.append(entry)
                        else:
                            moderate.append(entry)
            else:
                # Service-level advice even without specific CVEs
                svc_key = (port.service, port.number)
                if svc_key not in seen_service:
                    seen_service.add(svc_key)
                    fix = find_remediation(port, None, db)
                    if fix:
                        entry = {
                            "title": fix.get("title", f"{port.service} hardening"),
                            "cvss": 0.0,
                            "severity": Severity.INFO,
                            "port": f"{port.number}/{port.protocol}",
                            "service": port.service,
                            "steps": fix.get("steps", []),
                        }
                        effort = fix.get("effort", "moderate")
                        if effort == "quick_win":
                            quick_wins.append(entry)
                        elif effort == "architecture":
                            architecture.append(entry)
                        else:
                            moderate.append(entry)

    if not (quick_wins or moderate or architecture):
        console.print("\n[dim]No specific remediation advice available for detected services/CVEs.[/dim]")
        return

    console.print()
    console.print(Panel("[bold]Remediation Report[/bold]", border_style="green", padding=(0, 1)))

    if quick_wins:
        console.print("\n[bold green]  QUICK WINS[/bold green] [dim](patch or config change)[/dim]")
        _print_fixes(quick_wins)

    if moderate:
        console.print("\n[bold yellow]  MODERATE EFFORT[/bold yellow] [dim](requires testing/downtime)[/dim]")
        _print_fixes(moderate)

    if architecture:
        console.print("\n[bold red]  ARCHITECTURE CHANGES[/bold red] [dim](requires redesign)[/dim]")
        _print_fixes(architecture)

    console.print()


def _print_fixes(entries: list[dict]):
    """Print fix entries with steps."""
    # Sort by CVSS descending
    entries.sort(key=lambda e: e["cvss"], reverse=True)

    for entry in entries:
        sev = entry["severity"]
        cvss_str = f"CVSS {entry['cvss']:.1f}" if entry["cvss"] > 0 else ""
        port_info = f"port {entry['port']}/{entry['service']}" if entry['service'] else f"port {entry['port']}"
        meta = ", ".join(filter(None, [cvss_str, port_info]))

        console.print(f"\n    [bold]>>> {entry['title']}[/bold]", end="")
        if meta:
            console.print(f" [{sev.color}]({meta})[/{sev.color}]")
        else:
            console.print()

        for step in entry["steps"]:
            console.print(f"        - {step}")


def generate_fix_script(result: ScanResult, output_path: str) -> str:
    """Generate a bash remediation script from scan results.

    Commands are commented out — user must review and uncomment.
    Returns the output file path.
    """
    db = load_remediation_db()
    if not db:
        console.print("[dim]No remediation database found — cannot generate fix script.[/dim]")
        return ""

    lines = [
        "#!/usr/bin/env bash",
        "#",
        f"# Angalizi Remediation Script — {result.target}",
        f"# Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"# Profile: {result.profile}",
        "#",
        "# ╔══════════════════════════════════════════════════════════════╗",
        "# ║  DO NOT RUN THIS SCRIPT WITHOUT REVIEWING EACH COMMAND!    ║",
        "# ║  All commands are commented out for safety.                 ║",
        "# ║  Uncomment only the commands you want to execute.          ║",
        "# ╚══════════════════════════════════════════════════════════════╝",
        "#",
        "set -euo pipefail",
        "",
    ]

    quick_wins = []
    moderate = []
    architecture = []
    seen_cve = set()
    seen_service = set()

    for host in result.hosts:
        for port in host.ports:
            if port.state != PortState.OPEN:
                continue

            if port.vulnerabilities:
                for vuln in port.vulnerabilities:
                    key = (vuln.cve_id, port.number)
                    if key in seen_cve:
                        continue
                    seen_cve.add(key)
                    fix = find_remediation(port, vuln, db)
                    if fix and vuln.cve_id in db.get("cves", {}):
                        entry = {
                            "title": fix.get("title", vuln.cve_id),
                            "cvss": vuln.cvss,
                            "host": host.ip,
                            "port": f"{port.number}/{port.protocol}",
                            "service": port.service,
                            "steps": fix.get("steps", []),
                        }
                        effort = fix.get("effort", "moderate")
                        {"quick_win": quick_wins, "architecture": architecture}.get(effort, moderate).append(entry)

                svc_key = (port.service, port.number)
                if svc_key not in seen_service:
                    seen_service.add(svc_key)
                    svc_fix = find_remediation(port, None, db)
                    if svc_fix:
                        entry = {
                            "title": svc_fix.get("title", f"{port.service} hardening"),
                            "cvss": max((v.cvss for v in port.vulnerabilities), default=0.0),
                            "host": host.ip,
                            "port": f"{port.number}/{port.protocol}",
                            "service": port.service,
                            "steps": svc_fix.get("steps", []),
                        }
                        effort = svc_fix.get("effort", "moderate")
                        {"quick_win": quick_wins, "architecture": architecture}.get(effort, moderate).append(entry)
            else:
                svc_key = (port.service, port.number)
                if svc_key not in seen_service:
                    seen_service.add(svc_key)
                    fix = find_remediation(port, None, db)
                    if fix:
                        entry = {
                            "title": fix.get("title", f"{port.service} hardening"),
                            "cvss": 0.0,
                            "host": host.ip,
                            "port": f"{port.number}/{port.protocol}",
                            "service": port.service,
                            "steps": fix.get("steps", []),
                        }
                        effort = fix.get("effort", "moderate")
                        {"quick_win": quick_wins, "architecture": architecture}.get(effort, moderate).append(entry)

    if not (quick_wins or moderate or architecture):
        console.print("[dim]No remediation steps found for detected services/CVEs.[/dim]")
        return ""

    def _write_section(title: str, entries: list[dict]):
        entries.sort(key=lambda e: e["cvss"], reverse=True)
        lines.append(f"# {'=' * 60}")
        lines.append(f"# {title}")
        lines.append(f"# {'=' * 60}")
        lines.append("")
        for entry in entries:
            meta = f"CVSS {entry['cvss']:.1f}" if entry["cvss"] > 0 else "hardening"
            lines.append(f"# --- {entry['title']} ({meta}) ---")
            lines.append(f"# Host: {entry['host']}  Port: {entry['port']}  Service: {entry['service']}")
            for step in entry["steps"]:
                lines.append(f"# {step}")
            lines.append("")

    if quick_wins:
        _write_section("QUICK WINS (patch or config change)", quick_wins)
    if moderate:
        _write_section("MODERATE EFFORT (requires testing/downtime)", moderate)
    if architecture:
        _write_section("ARCHITECTURE CHANGES (requires redesign)", architecture)

    lines.append("# Done. Review and uncomment commands above before running.")
    lines.append("")

    path = Path(output_path)
    path.write_text("\n".join(lines))
    path.chmod(0o755)
    console.print(f"\n[green]Fix script generated:[/green] {path.resolve()}")
    return str(path.resolve())
