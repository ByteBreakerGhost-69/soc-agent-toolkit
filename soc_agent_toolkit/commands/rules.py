"""soc-agent rules: inspect and test Sigma rules."""

from __future__ import annotations

from argparse import Namespace

from rich import box
from rich.table import Table

from .. import sigma
from .common import EXIT_FINDINGS, EXIT_OK, InputError, console, load_ruleset, print_json, read_events, safe


def cmd_rules(args: Namespace) -> int:
    if args.rules_command == "check":
        return _check(args)
    ruleset = load_ruleset(args)
    if args.rules_command == "test":
        return _test(args, ruleset)
    if args.json:
        print_json([{**rule.summary(), "path": rule.path, "description": rule.description} for rule in ruleset.rules])
        return EXIT_OK
    table = Table(box=box.SIMPLE_HEAD, pad_edge=False)
    for name in ("Level", "Title", "ATT&CK", "File"):
        table.add_column(name)
    for rule in sorted(ruleset.rules, key=lambda r: (-sigma.LEVELS.index(r.level), r.title)):
        table.add_row(rule.level, safe(rule.title), ", ".join(rule.techniques), safe(rule.path))
    console.print(table)
    console.print(f"{len(ruleset.rules)} rules")
    return EXIT_OK


def _check(args: Namespace) -> int:
    try:
        ruleset = sigma.load_rules(args.paths, include_builtin=False)
    except FileNotFoundError as exc:
        raise InputError(f"Rules not found: {exc.args[0]}") from exc
    for path, reason in ruleset.errors:
        console.print(f"[red]not usable[/red] {safe(path)}: {safe(reason)}")
    console.print(f"{len(ruleset.rules)} rule(s) usable, {len(ruleset.errors)} not usable")
    return EXIT_FINDINGS if ruleset.errors else EXIT_OK


def _test(args: Namespace, ruleset: sigma.RuleSet) -> int:
    alerts = read_events(args.input).alerts
    hits = [(alert, rule) for alert in alerts for rule in ruleset.evaluate(alert)]
    if args.json:
        print_json([{"alert_id": alert["id"], **rule.summary()} for alert, rule in hits])
        return EXIT_OK
    for alert, rule in hits:
        console.print(
            f"[bold]{rule.level}[/bold] {safe(rule.title)} [dim]{alert['timestamp'] or ''} "
            f"{safe(alert['host'] or alert['src_ip'] or '')}[/dim]\n  {safe(alert['message'][:200])}"
        )
    console.print(f"{len(hits)} match(es) in {len(alerts)} event(s) with {len(ruleset.rules)} rule(s)")
    return EXIT_OK
