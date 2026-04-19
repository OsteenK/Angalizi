"""Angalizi CLI — Typer entry point."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .history import (
    compare_scans,
    get_scan,
    list_scans,
    print_comparison,
    print_scan_list,
    save_scan,
)
from .legal import confirm_authorization
from .remediation import generate_fix_script, print_remediation_report
from .reporter import (
    export_html,
    export_json,
    print_banner,
    print_host_table,
    print_port_table,
    print_scan_summary,
)
from .scanner import PROFILES, run_discovery, run_scan
from .vulns import enrich_from_nvd, extract_vulns_from_xml, print_vuln_table

app = typer.Typer(
    name="angalizi",
    help="Network vulnerability scanner CLI tool.",
    no_args_is_help=True,
    add_completion=False,
)
history_app = typer.Typer(
    name="history",
    help="Scan history — list, show, and compare past scans.",
    no_args_is_help=True,
)
app.add_typer(history_app, name="history")

console = Console()


def version_callback(value: bool):
    if value:
        console.print(f"angalizi {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show version and exit.",
        callback=version_callback,
        is_eager=True,
    ),
):
    """Angalizi — Network Vulnerability Scanner."""
    pass


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target IP, hostname, or CIDR range"),
    ports: Optional[str] = typer.Option(
        None, "-p", "--ports", help="Port specification (e.g., 22,80,443 or 1-1000)"
    ),
    profile: str = typer.Option(
        "standard", "-P", "--profile", help="Scan profile: quick, standard, deep, stealth"
    ),
    output: Optional[str] = typer.Option(
        None, "-o", "--output", help="Export results to JSON file"
    ),
    html: Optional[str] = typer.Option(
        None, "--html", help="Export results to HTML report file"
    ),
    fix: bool = typer.Option(
        False, "--fix", help="Generate a remediation shell script"
    ),
    targets_file: Optional[Path] = typer.Option(
        None, "-T", "--targets-file", help="File with targets (one per line) for batch scanning"
    ),
    nvd: bool = typer.Option(
        False, "--nvd", help="Enrich CVEs with NVD descriptions (slow, rate-limited)"
    ),
    accept_responsibility: bool = typer.Option(
        False,
        "--accept-responsibility",
        help="Accept legal responsibility without interactive prompt (for automation)",
    ),
):
    """Scan a target for open ports, services, and vulnerabilities."""
    print_banner()

    # Batch mode: read targets from file
    if targets_file:
        if not targets_file.exists():
            console.print(f"[red]Targets file not found:[/red] {targets_file}")
            raise typer.Exit(1)

        targets = []
        for line in targets_file.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)

        if not targets:
            console.print("[red]No targets found in file.[/red]")
            raise typer.Exit(1)

        console.print(f"[cyan]Batch scanning {len(targets)} target(s)[/cyan]\n")

        if not confirm_authorization(f"batch: {len(targets)} targets", accept_responsibility):
            raise typer.Exit(1)

        all_results = []
        for i, t in enumerate(targets, 1):
            console.print(f"\n[bold]━━━ Target {i}/{len(targets)}: {t} ━━━[/bold]")
            result = run_scan(t, ports, profile)
            extract_vulns_from_xml(result)
            if nvd:
                enrich_from_nvd(result)

            print_host_table(result)
            print_port_table(result)
            if result.total_vulns > 0:
                print_vuln_table(result)
                print_remediation_report(result)
            print_scan_summary(result)

            # Auto-save to history
            scan_id = save_scan(result)
            console.print(f"[dim]Saved to history as scan #{scan_id}[/dim]")

            if fix:
                ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
                safe_target = t.replace("/", "_").replace(":", "_")
                fix_path = f"angalizi-fix-{safe_target}-{ts}.sh"
                generate_fix_script(result, fix_path)

            all_results.append(result)

        # Batch summary
        console.print(f"\n[bold green]━━━ Batch Complete: {len(targets)} target(s) scanned ━━━[/bold green]")
        total_hosts = sum(r.total_hosts for r in all_results)
        total_vulns = sum(r.total_vulns for r in all_results)
        console.print(f"  Total hosts: {total_hosts}  |  Total vulns: {total_vulns}")

        if output:
            import json
            from dataclasses import asdict

            from .reporter import _serialize

            data = [asdict(r) for r in all_results]
            Path(output).write_text(json.dumps(data, indent=2, default=_serialize))
            console.print(f"\n[green]Batch results exported to:[/green] {Path(output).resolve()}")

        return

    # Single target mode
    if not confirm_authorization(target, accept_responsibility):
        raise typer.Exit(1)

    result = run_scan(target, ports, profile)
    extract_vulns_from_xml(result)

    if nvd:
        enrich_from_nvd(result)

    print_host_table(result)
    print_port_table(result)

    if result.total_vulns > 0:
        print_vuln_table(result)
        print_remediation_report(result)

    print_scan_summary(result)

    # Auto-save to history
    scan_id = save_scan(result)
    console.print(f"[dim]Saved to history as scan #{scan_id}[/dim]")

    if output:
        export_json(result, output)

    if html:
        export_html(result, html)

    if fix:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        safe_target = target.replace("/", "_").replace(":", "_")
        fix_path = f"angalizi-fix-{safe_target}-{ts}.sh"
        generate_fix_script(result, fix_path)


@app.command()
def discover(
    target: str = typer.Argument(..., help="Target network CIDR (e.g., 192.168.100.0/24)"),
    accept_responsibility: bool = typer.Option(
        False,
        "--accept-responsibility",
        help="Accept legal responsibility without interactive prompt",
    ),
):
    """Discover live hosts on a network (ping sweep)."""
    print_banner()

    if not confirm_authorization(target, accept_responsibility):
        raise typer.Exit(1)

    result = run_discovery(target)
    print_host_table(result)
    print_scan_summary(result)


@app.command()
def profiles():
    """List available scan profiles."""
    table = Table(
        title="Scan Profiles",
        title_style="bold cyan",
        border_style="cyan",
    )
    table.add_column("Profile", style="bold")
    table.add_column("Description")
    table.add_column("Nmap Args", style="dim")

    for name, info in PROFILES.items():
        args_str = " ".join(info["args"])
        table.add_row(name, info["description"], args_str)

    console.print(table)


# ── History subcommands ──────────────────────────────────────────


@history_app.command("list")
def history_list(
    target: Optional[str] = typer.Option(None, "-t", "--target", help="Filter by target"),
    limit: int = typer.Option(20, "-n", "--limit", help="Max results to show"),
):
    """List recent scans from history."""
    scans = list_scans(target=target, limit=limit)
    print_scan_list(scans)


@history_app.command("show")
def history_show(
    scan_id: int = typer.Argument(..., help="Scan ID to display"),
):
    """Show full details of a saved scan."""
    scan = get_scan(scan_id)
    if not scan:
        console.print(f"[red]Scan #{scan_id} not found.[/red]")
        raise typer.Exit(1)

    console.print(f"\n[bold]Scan #{scan['id']}[/bold] — {scan['target']} ({scan['profile']})")
    console.print(f"  Date: {scan['timestamp'][:19]}")
    console.print(f"  Hosts: {scan['hosts_count']}  Ports: {scan['ports_count']}  Vulns: {scan['vulns_count']}")

    result = scan["result"]
    for host in result.get("hosts", []):
        console.print(f"\n  [cyan]{host['ip']}[/cyan] ({host.get('hostname', '-')})")
        for port in host.get("ports", []):
            if port.get("state") != "open":
                continue
            vuln_count = len(port.get("vulnerabilities", []))
            vuln_str = f" [red]({vuln_count} vulns)[/red]" if vuln_count else ""
            console.print(
                f"    {port['number']}/{port['protocol']}  {port.get('service', '-')}  "
                f"{port.get('version', '')}{vuln_str}"
            )
            for v in port.get("vulnerabilities", []):
                cvss = v.get("cvss", 0)
                console.print(f"      {v['cve_id']}  CVSS {cvss:.1f}")


@history_app.command("compare")
def history_compare(
    id1: int = typer.Argument(..., help="First scan ID"),
    id2: int = typer.Argument(..., help="Second scan ID"),
):
    """Compare two scans to see what changed."""
    diff = compare_scans(id1, id2)
    if not diff:
        console.print("[red]One or both scan IDs not found.[/red]")
        raise typer.Exit(1)

    print_comparison(diff)
