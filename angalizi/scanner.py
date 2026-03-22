"""Nmap scanning engine with XML parsing."""

import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from typing import Optional

from rich.console import Console

from .models import Host, Port, PortState, ScanResult

console = Console()

PROFILES = {
    "quick": {
        "description": "Fast top-100 port scan with service detection",
        "args": ["-sV", "-T3", "-F", "--top-ports", "100"],
    },
    "standard": {
        "description": "Full port scan with service detection + vulnerability scripts",
        "args": ["-sV", "-T3", "--script", "vulners"],
    },
    "deep": {
        "description": "Comprehensive scan with OS detection, default scripts, and vuln scanning",
        "args": ["-sV", "-sC", "-T3", "--script", "vulners,vuln", "-O"],
    },
    "stealth": {
        "description": "Slow, evasive scan with rate limiting and vulnerability scripts",
        "args": [
            "-sV", "-T2", "--scan-delay", "500ms",
            "--max-rate", "50", "--script", "vulners",
        ],
    },
}


def _check_nmap():
    if not shutil.which("nmap"):
        console.print("[red]Error: nmap is not installed.[/red]")
        console.print("Install it: [cyan]sudo apt install nmap[/cyan]")
        sys.exit(1)


def _needs_sudo(args: list[str]) -> bool:
    sudo_flags = {"-O", "-sS", "-sA", "-sW", "-sM", "-sN", "-sF", "-sX"}
    return bool(sudo_flags & set(args))


def _run_nmap(target: str, extra_args: list[str]) -> str:
    """Run nmap with given args and return raw XML output."""
    _check_nmap()

    cmd = ["nmap", "-oX", "-"] + extra_args + [target]

    if _needs_sudo(extra_args):
        cmd = ["sudo"] + cmd

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        console.print("[red]Scan timed out after 10 minutes.[/red]")
        sys.exit(1)
    except FileNotFoundError:
        console.print("[red]Error: nmap not found in PATH.[/red]")
        sys.exit(1)

    if result.returncode != 0 and not result.stdout:
        console.print(f"[red]Nmap error:[/red] {result.stderr.strip()}")
        sys.exit(1)

    return result.stdout


def _parse_xml(xml_data: str, target: str, profile: str) -> ScanResult:
    """Parse nmap XML output into ScanResult."""
    root = ET.fromstring(xml_data)

    scan = ScanResult(
        target=target,
        profile=profile,
        nmap_version=root.get("version", ""),
        command=root.get("args", ""),
        start_time=root.get("startstr", ""),
    )

    runstats = root.find("runstats/finished")
    if runstats is not None:
        scan.end_time = runstats.get("timestr", "")
        scan.elapsed = runstats.get("elapsed", "")

    for host_elem in root.findall("host"):
        addr_elem = host_elem.find("address[@addrtype='ipv4']")
        if addr_elem is None:
            addr_elem = host_elem.find("address")
        if addr_elem is None:
            continue

        host = Host(ip=addr_elem.get("addr", ""))

        status = host_elem.find("status")
        if status is not None:
            host.state = status.get("state", "up")

        hostnames = host_elem.find("hostnames")
        if hostnames is not None:
            hostname_elem = hostnames.find("hostname")
            if hostname_elem is not None:
                host.hostname = hostname_elem.get("name", "")

        os_elem = host_elem.find("os/osmatch")
        if os_elem is not None:
            host.os = os_elem.get("name", "")

        ports_elem = host_elem.find("ports")
        if ports_elem is not None:
            for port_elem in ports_elem.findall("port"):
                port_num = int(port_elem.get("portid", "0"))
                proto = port_elem.get("protocol", "tcp")

                state_elem = port_elem.find("state")
                state_str = state_elem.get("state", "open") if state_elem is not None else "open"
                try:
                    port_state = PortState(state_str)
                except ValueError:
                    port_state = PortState.OPEN

                service_elem = port_elem.find("service")
                service_name = ""
                version = ""
                cpe = ""
                if service_elem is not None:
                    service_name = service_elem.get("name", "")
                    product = service_elem.get("product", "")
                    ver = service_elem.get("version", "")
                    extra = service_elem.get("extrainfo", "")
                    version_parts = [p for p in [product, ver, extra] if p]
                    version = " ".join(version_parts)

                    cpe_elem = service_elem.find("cpe")
                    if cpe_elem is not None and cpe_elem.text:
                        cpe = cpe_elem.text

                port = Port(
                    number=port_num,
                    protocol=proto,
                    state=port_state,
                    service=service_name,
                    version=version,
                    cpe=cpe,
                )

                # Store raw script elements for vuln parsing later
                port._script_elements = port_elem.findall("script")

                host.ports.append(port)

        host.ports.sort(key=lambda p: p.number)
        scan.hosts.append(host)

    return scan


def run_scan(
    target: str,
    ports: Optional[str] = None,
    profile: str = "standard",
) -> ScanResult:
    """Run a port scan against the target."""
    if profile not in PROFILES:
        console.print(f"[red]Unknown profile: {profile}[/red]")
        console.print(f"Available: {', '.join(PROFILES.keys())}")
        sys.exit(1)

    args = list(PROFILES[profile]["args"])

    if ports:
        # Remove -F and --top-ports flags that conflict with explicit -p
        args = [a for a in args if a not in ("-F",)]
        cleaned = []
        skip_next = False
        for i, a in enumerate(args):
            if skip_next:
                skip_next = False
                continue
            if a == "--top-ports":
                skip_next = True
                continue
            cleaned.append(a)
        args = cleaned
        args.extend(["-p", ports])

    console.print(f"[cyan]Scanning[/cyan] {target} [dim](profile: {profile})[/dim]")

    xml_data = _run_nmap(target, args)
    result = _parse_xml(xml_data, target, profile)

    return result


def run_discovery(target: str) -> ScanResult:
    """Run host discovery (ping sweep) against the target."""
    console.print(f"[cyan]Discovering hosts on[/cyan] {target}")

    xml_data = _run_nmap(target, ["-sn"])
    result = _parse_xml(xml_data, target, "discovery")

    return result
