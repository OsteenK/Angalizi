"""Scan history — SQLite storage, retrieval, and comparison."""

import json
import sqlite3
from dataclasses import asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.table import Table

from .models import PortState, ScanResult, Severity

console = Console()

DB_DIR = Path.home() / ".angalizi"
DB_PATH = DB_DIR / "history.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    profile TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    hosts_count INTEGER DEFAULT 0,
    ports_count INTEGER DEFAULT 0,
    vulns_count INTEGER DEFAULT 0,
    result_json TEXT NOT NULL
);
"""


def _serialize(obj):
    """JSON serializer for dataclass/enum fields."""
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, set):
        return list(obj)
    raise TypeError(f"Object of type {type(obj)} is not JSON serializable")


def _get_db() -> sqlite3.Connection:
    """Get or create the history database connection."""
    DB_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute(SCHEMA)
    conn.commit()
    return conn


def save_scan(result: ScanResult) -> int:
    """Save a scan result to history. Returns the scan ID."""
    conn = _get_db()
    data = asdict(result)
    result_json = json.dumps(data, default=_serialize)
    timestamp = datetime.now(timezone.utc).isoformat()

    up_hosts = len([h for h in result.hosts if h.state == "up"])
    open_ports = sum(
        len([p for p in h.ports if p.state == PortState.OPEN])
        for h in result.hosts
    )

    cursor = conn.execute(
        """INSERT INTO scans (target, profile, timestamp, hosts_count, ports_count, vulns_count, result_json)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (result.target, result.profile, timestamp, up_hosts, open_ports, result.total_vulns, result_json),
    )
    conn.commit()
    scan_id = cursor.lastrowid
    conn.close()
    return scan_id


def list_scans(target: Optional[str] = None, limit: int = 20) -> list[dict]:
    """List recent scans, optionally filtered by target."""
    conn = _get_db()
    if target:
        rows = conn.execute(
            "SELECT id, target, profile, timestamp, hosts_count, ports_count, vulns_count FROM scans WHERE target = ? ORDER BY id DESC LIMIT ?",
            (target, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, target, profile, timestamp, hosts_count, ports_count, vulns_count FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_scan(scan_id: int) -> Optional[dict]:
    """Get a scan by ID, including full result JSON."""
    conn = _get_db()
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if row is None:
        return None
    data = dict(row)
    data["result"] = json.loads(data["result_json"])
    return data


def compare_scans(id1: int, id2: int) -> Optional[dict]:
    """Compare two scans. Returns diff of hosts, ports, and vulns."""
    scan1 = get_scan(id1)
    scan2 = get_scan(id2)
    if not scan1 or not scan2:
        return None

    r1 = scan1["result"]
    r2 = scan2["result"]

    # Extract port sets: {(host_ip, port_num, protocol)}
    def _port_set(result: dict) -> set[tuple[str, int, str, str]]:
        ports = set()
        for host in result.get("hosts", []):
            for port in host.get("ports", []):
                if port.get("state") == "open":
                    ports.add((host["ip"], port["number"], port["protocol"], port.get("service", "")))
        return ports

    # Extract vuln sets: {(host_ip, port_num, cve_id)}
    def _vuln_set(result: dict) -> set[tuple[str, int, str, float]]:
        vulns = set()
        for host in result.get("hosts", []):
            for port in host.get("ports", []):
                for vuln in port.get("vulnerabilities", []):
                    vulns.add((host["ip"], port["number"], vuln["cve_id"], vuln.get("cvss", 0.0)))
        return vulns

    ports1 = _port_set(r1)
    ports2 = _port_set(r2)
    vulns1 = _vuln_set(r1)
    vulns2 = _vuln_set(r2)

    # Compare using (ip, port, proto) as key for ports
    ports1_keys = {(p[0], p[1], p[2]) for p in ports1}
    ports2_keys = {(p[0], p[1], p[2]) for p in ports2}
    vulns1_keys = {(v[0], v[1], v[2]) for v in vulns1}
    vulns2_keys = {(v[0], v[1], v[2]) for v in vulns2}

    return {
        "scan1": {"id": id1, "target": scan1["target"], "timestamp": scan1["timestamp"], "profile": scan1["profile"]},
        "scan2": {"id": id2, "target": scan2["target"], "timestamp": scan2["timestamp"], "profile": scan2["profile"]},
        "ports": {
            "added": [p for p in ports2 if (p[0], p[1], p[2]) not in ports1_keys],
            "removed": [p for p in ports1 if (p[0], p[1], p[2]) not in ports2_keys],
            "unchanged": len(ports1_keys & ports2_keys),
        },
        "vulns": {
            "new": [v for v in vulns2 if (v[0], v[1], v[2]) not in vulns1_keys],
            "fixed": [v for v in vulns1 if (v[0], v[1], v[2]) not in vulns2_keys],
            "unchanged": len(vulns1_keys & vulns2_keys),
        },
        "summary": {
            "hosts_delta": scan2["hosts_count"] - scan1["hosts_count"],
            "ports_delta": scan2["ports_count"] - scan1["ports_count"],
            "vulns_delta": scan2["vulns_count"] - scan1["vulns_count"],
        },
    }


def print_scan_list(scans: list[dict]):
    """Print scans as a Rich table."""
    if not scans:
        console.print("[yellow]No scans in history.[/yellow]")
        return

    table = Table(
        title="Scan History",
        title_style="bold cyan",
        border_style="cyan",
    )
    table.add_column("ID", style="bold", justify="right")
    table.add_column("Target")
    table.add_column("Profile")
    table.add_column("Date")
    table.add_column("Hosts", justify="center")
    table.add_column("Ports", justify="center")
    table.add_column("Vulns", justify="center")

    for s in scans:
        # Parse and format timestamp
        ts = s["timestamp"]
        try:
            dt = datetime.fromisoformat(ts)
            date_str = dt.strftime("%Y-%m-%d %H:%M")
        except ValueError:
            date_str = ts[:16]

        vuln_str = str(s["vulns_count"])
        if s["vulns_count"] > 0:
            vuln_str = f"[red]{s['vulns_count']}[/red]"

        table.add_row(
            str(s["id"]),
            s["target"],
            s["profile"],
            date_str,
            str(s["hosts_count"]),
            str(s["ports_count"]),
            vuln_str,
        )

    console.print(table)


def print_comparison(diff: dict):
    """Print scan comparison as Rich tables."""
    s1 = diff["scan1"]
    s2 = diff["scan2"]
    console.print(f"\n[bold]Comparing scan #{s1['id']} vs #{s2['id']}[/bold]")
    console.print(f"  Scan 1: {s1['target']} ({s1['profile']}) — {s1['timestamp'][:16]}")
    console.print(f"  Scan 2: {s2['target']} ({s2['profile']}) — {s2['timestamp'][:16]}")

    # Port changes
    ports = diff["ports"]
    if ports["added"] or ports["removed"]:
        table = Table(title="Port Changes", title_style="bold cyan", border_style="blue")
        table.add_column("Change", style="bold")
        table.add_column("Host")
        table.add_column("Port")
        table.add_column("Service")

        for p in ports["added"]:
            table.add_row("[green]+ ADDED[/green]", p[0], f"{p[1]}/{p[2]}", p[3])
        for p in ports["removed"]:
            table.add_row("[red]- REMOVED[/red]", p[0], f"{p[1]}/{p[2]}", p[3])

        console.print()
        console.print(table)
        console.print(f"  [dim]Unchanged ports: {ports['unchanged']}[/dim]")
    else:
        console.print("\n  [dim]No port changes.[/dim]")

    # Vuln changes
    vulns = diff["vulns"]
    if vulns["new"] or vulns["fixed"]:
        table = Table(title="Vulnerability Changes", title_style="bold red", border_style="red")
        table.add_column("Change", style="bold")
        table.add_column("Host")
        table.add_column("Port")
        table.add_column("CVE")
        table.add_column("CVSS", justify="center")

        for v in vulns["new"]:
            cvss_str = f"{v[3]:.1f}" if v[3] > 0 else "N/A"
            table.add_row("[red]+ NEW[/red]", v[0], str(v[1]), v[2], cvss_str)
        for v in vulns["fixed"]:
            cvss_str = f"{v[3]:.1f}" if v[3] > 0 else "N/A"
            table.add_row("[green]- FIXED[/green]", v[0], str(v[1]), v[2], cvss_str)

        console.print()
        console.print(table)
        console.print(f"  [dim]Unchanged vulns: {vulns['unchanged']}[/dim]")
    else:
        console.print("  [dim]No vulnerability changes.[/dim]")

    # Summary
    summary = diff["summary"]
    delta_parts = []
    for label, val in [("Hosts", summary["hosts_delta"]), ("Ports", summary["ports_delta"]), ("Vulns", summary["vulns_delta"])]:
        if val > 0:
            delta_parts.append(f"{label}: [red]+{val}[/red]")
        elif val < 0:
            delta_parts.append(f"{label}: [green]{val}[/green]")
        else:
            delta_parts.append(f"{label}: [dim]0[/dim]")

    console.print(f"\n  [bold]Delta:[/bold] {' | '.join(delta_parts)}")
