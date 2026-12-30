"""soc-agent watch: follow a log file and alert on incidents."""

from __future__ import annotations

import json
import os
from argparse import Namespace

from .. import notify
from ..cases import CaseStore
from ..watch import Watcher, follow
from .common import EXIT_OK, TIER_STYLE, InputError, console, err_console, load_ruleset, read_assets, safe


def cmd_watch(args: Namespace) -> int:
    webhook = args.webhook or os.environ.get("SOC_WEBHOOK_URL")
    if webhook:
        try:
            notify.validate_url(webhook)
        except notify.WebhookError as exc:
            raise InputError(str(exc)) from exc
    if not os.path.isfile(args.file):
        raise InputError(f"File not found: {args.file}")

    watcher = Watcher(
        rules=load_ruleset(args),
        asset_criticality=read_assets(args.assets),
        min_tier=args.min_tier,
        offline=args.offline,
    )
    store = CaseStore() if args.save else None
    target = f", notifying {notify.detect_style(webhook)} webhook" if webhook else ""
    err_console.print(f"Watching {safe(args.file)} for {args.min_tier} or higher{target}. Ctrl+C stops.")
    try:
        for incident in follow(args.file, watcher, interval=args.interval, from_start=args.from_start):
            if args.json:
                print(json.dumps(incident, ensure_ascii=False), flush=True)
            else:
                style = TIER_STYLE[incident["priority_tier"]]
                console.print(
                    f"[dim]{incident['last_seen'] or ''}[/dim] [{style}]{incident['priority_tier']} "
                    f"{incident['priority_score']}[/] {safe(incident['title'])} [dim]{incident['id']}[/dim]"
                )
                console.print(f"  [dim]next:[/dim] {safe(incident['recommended_actions'][0])}")
            if store:
                store.save_incident(incident)
            if webhook and not notify.send(webhook, incident):
                err_console.print("[yellow]The webhook did not accept the notification.[/yellow]")
    except KeyboardInterrupt:
        pass
    finally:
        if store:
            store.close()
    skipped = f", {watcher.lines_skipped} line(s) skipped" if watcher.lines_skipped else ""
    err_console.print(f"\nStopped after {watcher.events_seen} event(s){skipped}.")
    return EXIT_OK
