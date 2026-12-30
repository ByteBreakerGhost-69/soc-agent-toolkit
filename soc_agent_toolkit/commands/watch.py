"""soc-agent watch: follow a log file and alert on incidents."""

from __future__ import annotations

import json
import os
import time
from argparse import Namespace
from typing import Any

from .. import network, notify
from ..cases import CaseStore
from ..watch import Notifier, Watcher, follow
from .common import EXIT_OK, InputError, err_console, load_ruleset, read_assets, safe
from .ui import incident_line


def cmd_watch(args: Namespace) -> int:
    webhook = args.webhook or os.environ.get("SOC_WEBHOOK_URL")
    if webhook:
        try:
            notify.validate_url(webhook)
        except notify.WebhookError as exc:
            raise InputError(str(exc)) from exc
        if args.offline and not network.is_loopback(webhook):
            raise InputError("--offline forbids sending to a webhook. Use --no-lookups to skip only reputation checks.")
    if not os.path.isfile(args.file):
        raise InputError(f"File not found: {args.file}")

    watcher = Watcher(
        rules=load_ruleset(args),
        asset_criticality=read_assets(args.assets),
        min_tier=args.min_tier,
        offline=args.offline,
        no_lookups=args.no_lookups,
    )
    metrics = watcher.metrics
    notifier = Notifier(lambda incident: notify.send(webhook or "", incident), metrics) if webhook else None
    store = CaseStore() if args.save else None
    target = f", notifying {notify.detect_style(webhook)} webhook" if webhook else ""
    err_console.print(f"Watching {safe(args.file)} for {args.min_tier} or higher{target}. Ctrl+C stops.")

    shown: dict[str, Any] = {"at": time.monotonic(), "problems": []}

    def on_cycle() -> None:
        if notifier:
            notifier.retry_due()
        kinds = [p.split(" ", 1)[1] for p in metrics.problems()]
        due = args.metrics_interval and time.monotonic() - shown["at"] >= args.metrics_interval
        if kinds != shown["problems"] or due:  # a new kind of problem is shown at once
            shown.update(at=time.monotonic(), problems=kinds)
            _show_metrics(metrics.as_dict(), args.json)

    try:
        for incident in follow(
            args.file, watcher, interval=args.interval, from_start=args.from_start, state_path=args.state, on_cycle=on_cycle
        ):
            if args.json:
                print(json.dumps(incident, ensure_ascii=False), flush=True)
            else:
                incident_line(incident)
            if store:
                store.save_incident(incident)
            if notifier:
                notifier.notify(incident)
    except KeyboardInterrupt:
        pass
    finally:
        if store:
            store.close()
        if notifier:
            notifier.give_up()
    err_console.print("Stopped.")
    _show_metrics(metrics.as_dict(), args.json)
    return EXIT_OK


def _show_metrics(metrics: dict[str, Any], as_json: bool) -> None:
    """On stderr, so that stdout holds incidents only."""
    if as_json:
        err_console.print(json.dumps({"metrics": metrics}), markup=False, soft_wrap=True)
        return
    err_console.print(
        f"[dim]{metrics['events']} events, {metrics['incidents_reported']} incidents reported, "
        f"buffer {metrics['buffered']}/{metrics['buffer_capacity']}, "
        f"notifications {metrics['notifications_sent']} sent, {metrics['notifications_pending']} pending, "
        f"{metrics['notifications_failed']} failed[/dim]"
    )
    for problem in metrics["problems"]:
        err_console.print(f"[yellow]  {safe(problem)}[/yellow]")
