"""Angalizi CLI — Typer entry point."""

from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .legal import confirm_authorization
from .remediation import print_remediation_report
from .reporter import (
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

    if not confirm_authorization(target, accept_responsibility):
        raise typer.Exit(1)

    result = run_scan(target, ports, profile)

    # Extract vulnerabilities from nmap script output
    extract_vulns_from_xml(result)

    # Optionally enrich from NVD
    if nvd:
        enrich_from_nvd(result)

    # Display results
    print_host_table(result)
    print_port_table(result)

    if result.total_vulns > 0:
        print_vuln_table(result)
        print_remediation_report(result)

    print_scan_summary(result)

    if output:
        export_json(result, output)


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
