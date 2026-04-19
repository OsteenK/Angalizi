"""Rich terminal output, JSON export, and HTML report generation."""

import json
from dataclasses import asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .models import Host, PortState, ScanResult, Severity
from .remediation import load_remediation_db, find_remediation

console = Console()

BANNER = r"""[bold red]
     _                    _ _     _
    / \   _ __   __ _  __ _| (_)___(_)
   / _ \ | '_ \ / _` |/ _` | | |_  / |
  / ___ \| | | | (_| | (_| | | |/ /| |
 /_/   \_\_| |_|\__, |\__,_|_|_/___|_|
                |___/[/bold red]
[dim]  Network Vulnerability Scanner v{version}[/dim]
"""


def print_banner():
    console.print(BANNER.format(version=__version__))


def print_host_table(result: ScanResult):
    """Print discovered hosts table."""
    if not result.hosts:
        console.print("[yellow]No hosts found.[/yellow]")
        return

    table = Table(
        title="Discovered Hosts",
        title_style="bold cyan",
        border_style="cyan",
    )
    table.add_column("IP Address", style="bold")
    table.add_column("Hostname")
    table.add_column("State", justify="center")
    table.add_column("OS")
    table.add_column("Open Ports", justify="center")

    for host in result.hosts:
        open_ports = len([p for p in host.ports if p.state == PortState.OPEN])
        state_color = "green" if host.state == "up" else "red"
        table.add_row(
            host.ip,
            host.hostname or "-",
            f"[{state_color}]{host.state}[/{state_color}]",
            host.os or "-",
            str(open_ports) if host.ports else "-",
        )

    console.print(table)


def print_port_table(result: ScanResult):
    """Print open ports for each host."""
    for host in result.hosts:
        if not host.ports:
            continue

        open_ports = [p for p in host.ports if p.state == PortState.OPEN]
        if not open_ports:
            continue

        title = f"Open Ports — {host.ip}"
        if host.hostname:
            title += f" ({host.hostname})"

        table = Table(
            title=title,
            title_style="bold cyan",
            border_style="blue",
            show_lines=True,
        )
        table.add_column("Port", style="bold", justify="right")
        table.add_column("Protocol")
        table.add_column("Service", style="cyan")
        table.add_column("Version")
        table.add_column("Vulns", justify="center")

        for port in open_ports:
            vuln_count = len(port.vulnerabilities)
            vuln_str = "-"
            if vuln_count > 0:
                max_cvss = max(v.cvss for v in port.vulnerabilities)
                sev = Severity.from_cvss(max_cvss)
                vuln_str = f"[{sev.color}]{vuln_count}[/{sev.color}]"

            table.add_row(
                str(port.number),
                port.protocol,
                port.service or "-",
                port.version or "-",
                vuln_str,
            )

        console.print()
        console.print(table)


def print_scan_summary(result: ScanResult):
    """Print scan summary panel."""
    up_hosts = len([h for h in result.hosts if h.state == "up"])
    total_ports = sum(
        len([p for p in h.ports if p.state == PortState.OPEN])
        for h in result.hosts
    )
    total_vulns = result.total_vulns

    lines = [
        f"  Target:    [bold]{result.target}[/bold]",
        f"  Profile:   {result.profile}",
        f"  Hosts:     {up_hosts} up",
        f"  Ports:     {total_ports} open",
    ]

    if total_vulns > 0:
        lines.append(f"  Vulns:     [bold red]{total_vulns}[/bold red]")

    if result.elapsed:
        lines.append(f"  Duration:  {result.elapsed}s")

    if result.command:
        lines.append(f"  Command:   [dim]{result.command}[/dim]")

    summary = "\n".join(lines)
    console.print()
    console.print(Panel(summary, title="[bold]Scan Summary[/bold]", border_style="green", padding=(0, 1)))


def _serialize(obj):
    """JSON serializer for dataclass/enum fields."""
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, set):
        return list(obj)
    raise TypeError(f"Object of type {type(obj)} is not JSON serializable")


def export_json(result: ScanResult, output_path: str):
    """Export scan results to JSON file."""
    # Convert to dict, handling enums
    data = asdict(result)

    path = Path(output_path)
    with open(path, "w") as f:
        json.dump(data, f, indent=2, default=_serialize)

    console.print(f"\n[green]Results exported to:[/green] {path.resolve()}")


def export_html(result: ScanResult, output_path: str):
    """Export scan results as a self-contained HTML report."""
    template_dir = Path(__file__).parent / "templates"
    env = Environment(loader=FileSystemLoader(str(template_dir)), autoescape=True)
    template = env.get_template("report.html")

    # Prepare result dict for template (serialize enums to strings)
    result_dict = json.loads(json.dumps(asdict(result), default=_serialize))

    # Add max_severity helper to each port
    for host in result_dict.get("hosts", []):
        for port in host.get("ports", []):
            if port.get("vulnerabilities"):
                max_cvss = max(v.get("cvss", 0) for v in port["vulnerabilities"])
                port["max_severity"] = Severity.from_cvss(max_cvss).value
            else:
                port["max_severity"] = "info"

    # Collect all vulns for the flat vuln table
    all_vulns = []
    for host in result_dict.get("hosts", []):
        for port in host.get("ports", []):
            for vuln in port.get("vulnerabilities", []):
                all_vulns.append({
                    "cve_id": vuln["cve_id"],
                    "cvss": vuln.get("cvss", 0.0),
                    "severity": Severity.from_cvss(vuln.get("cvss", 0.0)).value,
                    "description": vuln.get("description", ""),
                    "url": vuln.get("url", ""),
                    "port_info": f"{port['number']}/{port['protocol']} ({port.get('service', '')})",
                })
    all_vulns.sort(key=lambda v: v["cvss"], reverse=True)

    # Build remediation entries for template
    db = load_remediation_db()
    quick_wins, moderate, architecture = [], [], []
    seen_cve, seen_service = set(), set()

    for host in result.hosts:
        for port in host.ports:
            if port.vulnerabilities:
                for vuln in port.vulnerabilities:
                    key = (vuln.cve_id, port.number)
                    if key in seen_cve:
                        continue
                    seen_cve.add(key)
                    fix = find_remediation(port, vuln, db)
                    if fix:
                        cve_db = db.get("cves", {})
                        if vuln.cve_id in cve_db:
                            entry = {
                                "title": fix.get("title", vuln.cve_id),
                                "cvss": vuln.cvss,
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
                            "port": f"{port.number}/{port.protocol}",
                            "service": port.service,
                            "steps": svc_fix.get("steps", []),
                        }
                        effort = svc_fix.get("effort", "moderate")
                        {"quick_win": quick_wins, "architecture": architecture}.get(effort, moderate).append(entry)

    has_remediation = bool(quick_wins or moderate or architecture)
    remediation_groups = [
        ("quick", "Quick Wins", sorted(quick_wins, key=lambda e: e["cvss"], reverse=True)),
        ("moderate", "Moderate Effort", sorted(moderate, key=lambda e: e["cvss"], reverse=True)),
        ("architecture", "Architecture Changes", sorted(architecture, key=lambda e: e["cvss"], reverse=True)),
    ]

    # Counts
    host_count = len([h for h in result.hosts if h.state == "up"])
    port_count = sum(len([p for p in h.ports if p.state == PortState.OPEN]) for h in result.hosts)

    html = template.render(
        result=result_dict,
        all_vulns=all_vulns,
        remediation_entries=has_remediation,
        remediation_groups=remediation_groups,
        host_count=host_count,
        port_count=port_count,
        vuln_count=result.total_vulns,
        version=__version__,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )

    path = Path(output_path)
    path.write_text(html)
    console.print(f"\n[green]HTML report exported to:[/green] {path.resolve()}")
