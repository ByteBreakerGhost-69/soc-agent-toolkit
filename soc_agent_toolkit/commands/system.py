"""soc-agent status, config, doctor and version."""

from __future__ import annotations

import os
import platform
import sqlite3
import sys
from argparse import Namespace
from importlib import import_module
from typing import Any

import requests
from rich import box
from rich.table import Table

from .. import __version__, config, mitre, sigma
from ..cases import CaseStore
from .common import EXIT_OK, EXIT_RUNTIME_ERROR, console, print_json, safe

_LABELS = {"virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB", "otx": "AlienVault OTX", "claude": "Claude AI"}


def cmd_version(_: Namespace) -> int:
    console.print(f"SOC Agent Toolkit v{__version__}", highlight=False)
    return EXIT_OK


def status_data() -> dict[str, Any]:
    return {
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.system(),
        "attack_version": mitre.attack_version(),
        "builtin_rules": len(sigma.load_rules().rules),
        "model": config.ANTHROPIC_MODEL,
        "integrations": config.configured_integrations(),
    }


def status_table(data: dict[str, Any]) -> Table:
    table = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
    table.add_column(style="bold")
    table.add_column()
    table.add_row("Version", f"{data['version']} (Python {data['python']}, {data['platform']})")
    table.add_row("Detection", f"{data['builtin_rules']} built-in Sigma rules, ATT&CK v{data['attack_version']}")
    for name, configured in data["integrations"].items():
        state = "[green]key set[/green]" if configured else f"[dim]off, set {config.API_KEY_VARS[name]}[/dim]"
        if name == "claude" and configured:
            state += f" ({safe(data['model'])})"
        table.add_row(_LABELS[name], state)
    return table


def cmd_status(args: Namespace) -> int:
    data = status_data()
    if args.json:
        print_json(data)
    else:
        console.print(status_table(data))
    return EXIT_OK


def cmd_config(args: Namespace) -> int:
    settings = config.as_dict()
    if args.json:
        print_json({"configuration": settings, "integrations": config.configured_integrations()})
        return EXIT_OK
    table = Table(box=box.SIMPLE, show_header=False, pad_edge=False)
    table.add_column(style="bold")
    table.add_column(overflow="fold")
    for name, value in settings.items():
        table.add_row(name, safe(value))
    console.print(table)
    console.print("[dim]Every setting has an environment variable, see docs/configuration.md[/dim]")
    return EXIT_OK


def cmd_doctor(args: Namespace) -> int:
    """Check that everything the toolkit needs really works."""
    checks: list[tuple[str, bool, str]] = [
        ("Python", sys.version_info >= (3, 10), platform.python_version()),
    ]
    for module in ("requests", "httpx", "rich", "yaml", "dateutil", "anthropic"):
        try:
            import_module(module)
            checks.append((module, True, "available"))
        except ImportError:
            checks.append((module, False, "missing"))

    ruleset = sigma.load_rules()
    checks.append(("Sigma rules", not ruleset.errors, f"{len(ruleset.rules)} loaded, {len(ruleset.errors)} failed"))
    checks.append(("ATT&CK catalog", bool(mitre.technique("T1059.001")), f"v{mitre.attack_version()}"))
    try:
        # Do not create a database just to check it.
        if os.path.exists(config.CASES_DB_PATH):
            with CaseStore() as store:
                checks.append(("Case database", True, f"{len(store.list('all'))} case(s)"))
        else:
            checks.append(("Case database", True, "not created yet"))
    except (OSError, sqlite3.Error) as exc:
        checks.append(("Case database", False, str(exc)))
    configured = config.configured_integrations()
    checks.append(("Integrations", True, f"{sum(configured.values())}/{len(configured)} configured"))

    if args.network:
        for name, url in (
            ("VirusTotal", "https://www.virustotal.com"),
            ("AbuseIPDB", "https://api.abuseipdb.com"),
            ("AlienVault OTX", "https://otx.alienvault.com"),
            ("Claude API", "https://api.anthropic.com"),
        ):
            try:
                response = requests.get(url, timeout=config.HTTP_TIMEOUT_SECONDS)
                checks.append((f"{name} network", True, f"reachable (HTTP {response.status_code})"))
            except requests.RequestException as exc:
                checks.append((f"{name} network", False, f"unreachable ({type(exc).__name__})"))

    failed = sum(1 for _, ok, _ in checks if not ok)
    if args.json:
        print_json(
            {
                "checks": [{"name": n, "status": "pass" if ok else "fail", "details": d} for n, ok, d in checks],
                "failed": failed,
            }
        )
    else:
        table = Table(box=box.SIMPLE_HEAD, pad_edge=False)
        for column in ("Check", "Result", "Details"):
            table.add_column(column)
        for name, ok, details in checks:
            table.add_row(name, "[green]pass[/green]" if ok else "[red]fail[/red]", safe(details))
        console.print(table)
        console.print("[green]All checks passed.[/green]" if not failed else f"[red]{failed} check(s) failed.[/red]")
    return EXIT_RUNTIME_ERROR if failed else EXIT_OK
