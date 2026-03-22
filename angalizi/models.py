"""Data models for Angalizi scan results."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class PortState(Enum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    OPEN_FILTERED = "open|filtered"


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @classmethod
    def from_cvss(cls, score: float) -> "Severity":
        if score >= 9.0:
            return cls.CRITICAL
        elif score >= 7.0:
            return cls.HIGH
        elif score >= 4.0:
            return cls.MEDIUM
        elif score > 0.0:
            return cls.LOW
        return cls.INFO

    @property
    def color(self) -> str:
        return {
            Severity.CRITICAL: "bold red",
            Severity.HIGH: "red",
            Severity.MEDIUM: "yellow",
            Severity.LOW: "green",
            Severity.INFO: "dim",
        }[self]


@dataclass
class Vulnerability:
    cve_id: str
    cvss: float
    severity: Severity = field(init=False)
    description: str = ""
    url: str = ""

    def __post_init__(self):
        self.severity = Severity.from_cvss(self.cvss)
        if not self.url and self.cve_id.startswith("CVE-"):
            self.url = f"https://nvd.nist.gov/vuln/detail/{self.cve_id}"


@dataclass
class Port:
    number: int
    protocol: str = "tcp"
    state: PortState = PortState.OPEN
    service: str = ""
    version: str = ""
    cpe: str = ""
    vulnerabilities: list[Vulnerability] = field(default_factory=list)


@dataclass
class Host:
    ip: str
    hostname: str = ""
    state: str = "up"
    os: str = ""
    ports: list[Port] = field(default_factory=list)


@dataclass
class ScanResult:
    target: str
    profile: str
    hosts: list[Host] = field(default_factory=list)
    start_time: str = ""
    end_time: str = ""
    elapsed: str = ""
    nmap_version: str = ""
    command: str = ""

    @property
    def total_hosts(self) -> int:
        return len(self.hosts)

    @property
    def total_ports(self) -> int:
        return sum(len(h.ports) for h in self.hosts)

    @property
    def total_vulns(self) -> int:
        return sum(
            len(p.vulnerabilities) for h in self.hosts for p in h.ports
        )
