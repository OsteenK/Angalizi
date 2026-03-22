"""Legal disclaimer, consent gate, and audit logging."""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

console = Console()

DISCLAIMER = """[bold red]⚠  LEGAL DISCLAIMER  ⚠[/bold red]

Angalizi is a network vulnerability scanner intended [bold]ONLY[/bold] for:
  • Networks you own
  • Networks you have [bold]explicit written authorization[/bold] to test

[bold yellow]Unauthorized scanning is illegal under:[/bold yellow]

  [cyan]Kenya[/cyan]  — Computer Misuse and Cybercrimes Act 2018
            Sections 14 (Unauthorized access), 15 (Access with intent
            to commit offence), 16 (Unauthorized interference)
            Penalty: Up to KES 5,000,000 fine and/or 3 years imprisonment

  [cyan]USA[/cyan]    — Computer Fraud and Abuse Act (CFAA), 18 U.S.C. § 1030
  [cyan]EU[/cyan]     — Directive 2013/40/EU on attacks against information systems
  [cyan]UK[/cyan]     — Computer Misuse Act 1990

[bold]You are solely responsible for ensuring you have proper authorization
before scanning any target.[/bold]"""

CONSENT_DIR = Path.home() / ".angalizi"
CONSENT_LOG = CONSENT_DIR / "consent.log"


def _ensure_consent_dir():
    CONSENT_DIR.mkdir(parents=True, exist_ok=True)


def log_consent(target: str, accepted: bool, automated: bool = False):
    _ensure_consent_dir()
    timestamp = datetime.now(timezone.utc).isoformat()
    mode = "automated" if automated else "interactive"
    status = "ACCEPTED" if accepted else "DECLINED"
    entry = f"[{timestamp}] {status} ({mode}) target={target} user={os.getenv('USER', 'unknown')}\n"
    with open(CONSENT_LOG, "a") as f:
        f.write(entry)


def confirm_authorization(target: str, accept_responsibility: bool = False) -> bool:
    """Show legal disclaimer and require explicit consent.

    Returns True if user consents, False otherwise.
    """
    if accept_responsibility:
        log_consent(target, accepted=True, automated=True)
        console.print(
            "[dim]--accept-responsibility flag set. Consent logged.[/dim]\n"
        )
        return True

    console.print()
    console.print(Panel(DISCLAIMER, title="[bold red]ANGALIZI[/bold red]", border_style="red", padding=(1, 2)))
    console.print()
    console.print(f"  Target: [bold cyan]{target}[/bold cyan]")
    console.print()

    try:
        response = console.input(
            '  Type [bold yellow]I CONFIRM[/bold yellow] to accept responsibility and proceed: '
        )
    except (KeyboardInterrupt, EOFError):
        console.print("\n[dim]Scan cancelled.[/dim]")
        log_consent(target, accepted=False)
        return False

    if response.strip() == "I CONFIRM":
        log_consent(target, accepted=True)
        console.print("[green]  Consent recorded. Proceeding...[/green]\n")
        return True
    else:
        console.print("[red]  Consent not given. Scan aborted.[/red]")
        log_consent(target, accepted=False)
        return False
