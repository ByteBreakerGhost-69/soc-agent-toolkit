"""Interactive shell: the CLI commands without typing ``soc-agent`` every time."""

from __future__ import annotations

import os
import shlex

from rich.table import Table

from .cli import build_parser, run
from .commands.common import EXIT_OK, console, safe
from .commands.system import status_data, status_table
from .logging_setup import configure_logging

LOGO = r"""
  ███████╗ ██████╗  ██████╗
  ██╔════╝██╔═══██╗██╔════╝
  ███████╗██║   ██║██║
  ╚════██║██║   ██║██║
  ███████║╚██████╔╝╚██████╗
  ╚══════╝ ╚═════╝  ╚═════╝"""
AUTHOR = "by ByteBreakerGhost / Maulana Yasyfa'u Al Azhiim Yudho Leksono"

COMMANDS = [
    ("analyze FILE", "Find and rank the incidents in a file"),
    ("investigate FILE", "Ask Claude about them"),
    ("watch FILE", "Follow a log and alert on incidents"),
    ("cases list", "Open cases"),
    ("rules list", "Active Sigma rules"),
    ('mitre "TEXT"', "Map text to MITRE ATT&CK"),
    ("enrich INDICATOR", "Check an IP, domain or hash"),
    ("status", "Version and integrations"),
    ("help / exit", ""),
]


def show_banner() -> None:
    console.print(f"[bold cyan]{LOGO}[/bold cyan]\n  [dim]{AUTHOR}[/dim]\n", highlight=False)
    console.print(status_table(status_data()))
    show_help()


def show_help() -> None:
    table = Table(box=None, show_header=False, pad_edge=False, padding=(0, 3, 0, 0))
    table.add_column(style="green")
    table.add_column()
    for command, description in COMMANDS:
        table.add_row(safe(command), description)
    console.print(table)
    console.print("[dim]Add -h to a command for its options.[/dim]")


def _split(line: str) -> list[str]:
    """Split like a shell, but keep Windows paths intact on Windows."""
    if os.name == "nt":
        return [part.strip("\"'") for part in shlex.split(line, posix=False)]
    return shlex.split(line)


def run_interactive() -> int:
    configure_logging()
    show_banner()
    parser = build_parser()
    while True:
        try:
            line = console.input("\n[bold cyan]soc-agent[/bold cyan] > ").strip()
        except (KeyboardInterrupt, EOFError):
            break
        if line in ("exit", "quit"):
            break
        if line == "help":
            show_help()
            continue
        if not line:
            continue
        try:
            run(parser.parse_args(_split(line)))
        except ValueError as exc:
            console.print(f"[red]Error:[/red] {safe(exc)}")
        except SystemExit:  # argparse already printed help or the error
            continue
        except KeyboardInterrupt:
            console.print("[yellow]Stopped.[/yellow]")
    console.print("Goodbye.")
    return EXIT_OK
