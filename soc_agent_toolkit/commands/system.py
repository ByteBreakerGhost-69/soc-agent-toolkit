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

from .. import __version__, ai, config, mitre, settings, sigma
from ..cases import CaseStore
from .common import EXIT_OK, EXIT_RUNTIME_ERROR, console, print_json, safe
from .setup import label
from .ui import action, hook


def cmd_version(_: Namespace) -> int:
    console.print(f"SOC Agent Toolkit v{__version__}", highlight=False)
    return EXIT_OK


def status_data() -> dict[str, Any]:
    chosen = ai.selection()
    return {
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.system(),
        "attack_version": mitre.attack_version(),
        "builtin_rules": len(sigma.load_rules().rules),
        "ai": {
            "provider": chosen.provider.id if chosen else None,
            "model": chosen.model if chosen else None,
            "problem": ai.problem(),
        },
        "integrations": config.configured_integrations(),
    }


def ai_line() -> str:
    """The AI in use, or what to do about it, as Rich markup."""
    chosen, reason = ai.selection(), ai.problem()
    if chosen and not reason:
        return f"{safe(chosen.model)} [dim]· {chosen.provider.label}[/dim]"
    return "[dim]off[/dim]" if chosen is None else f"[yellow]{safe(reason)}[/yellow]"


def intel_line() -> str:
    ready = [label(name) for name in config.THREAT_INTEL if settings.api_key(name)]
    return ", ".join(ready) or "[dim]off[/dim]"


def cmd_status(args: Namespace) -> int:
    data = status_data()
    if args.json:
        print_json(data)
    else:
        action("Status")
        hook(f"[dim]version[/dim]       {data['version']} (Python {data['python']}, {data['platform']})")
        hook(f"[dim]detection[/dim]     {data['builtin_rules']} Sigma rules, ATT&CK v{data['attack_version']}", first=False)
        hook(f"[dim]AI[/dim]            {ai_line()}", first=False)
        hook(f"[dim]threat intel[/dim]  {intel_line()}", first=False)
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
    for module in ("requests", "httpx", "rich", "yaml", "dateutil", "prompt_toolkit", "anthropic"):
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
    intel = sum(configured[name] for name in config.THREAT_INTEL)
    checks.append(("Threat intelligence", True, f"{intel}/{len(config.THREAT_INTEL)} keys set"))
    chosen = ai.selection()
    checks.append(("AI", chosen is None or not ai.problem(), ai.problem() or f"{chosen and chosen.model}"))

    if args.network:
        for name, url in (
            ("VirusTotal", "https://www.virustotal.com"),
            ("AbuseIPDB", "https://api.abuseipdb.com"),
            ("AlienVault OTX", "https://otx.alienvault.com"),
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
