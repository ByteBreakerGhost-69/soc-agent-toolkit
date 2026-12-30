"""soc-agent analyze: the full pipeline over one or more files."""

from __future__ import annotations

from argparse import Namespace
from pathlib import Path
from typing import Any

from rich import box
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from .. import export, pipeline, report
from ..cases import CaseStore
from ..scoring import TIERS, at_least
from .common import (
    EXIT_FINDINGS,
    EXIT_OK,
    TIER_STYLE,
    InputError,
    console,
    err_console,
    load_ruleset,
    print_json,
    read_assets,
    read_events,
    safe,
    write_file,
)

_REPORT_RENDERERS = {
    ".html": report.render_html,
    ".htm": report.render_html,
    ".md": report.render_markdown,
    ".markdown": report.render_markdown,
}


def analyze(args: Namespace, use_ai: bool = True) -> dict[str, Any]:
    """Run the pipeline with the options shared by analyze, investigate and watch."""
    parsed = read_events(args.input)
    assets = read_assets(args.assets)
    rules = load_ruleset(args)
    with err_console.status("Starting") as status:
        return pipeline.run_pipeline(
            parsed,
            assets,
            rules=rules,
            use_stix_mitre=args.stix_mitre,
            offline=args.offline,
            use_ai=use_ai,
            progress_callback=lambda message: status.update(message),
        )


def _parse_exports(values: list[str] | None) -> list[tuple[str, str]]:
    exports = []
    for value in values or []:
        kind, _, path = value.partition("=")
        if kind not in export.EXPORTERS or not path:
            raise InputError(f"--export expects FORMAT=FILE with FORMAT one of {', '.join(export.EXPORTERS)}")
        exports.append((kind, path))
    return exports


def cmd_analyze(args: Namespace) -> int:
    # Check the output options first: a typo must not cost a whole analysis.
    exports = _parse_exports(args.export)
    for path in args.report or []:
        if Path(path).suffix.lower() not in _REPORT_RENDERERS:
            raise InputError("--report expects a file name ending in .html or .md")

    result = analyze(args, use_ai=not args.no_ai)

    for path in args.report or []:
        write_file(path, _REPORT_RENDERERS[Path(path).suffix.lower()](result))
        err_console.print(f"Report written to {safe(path)}")
    for kind, path in exports:
        write_file(path, export.EXPORTERS[kind](result))
        err_console.print(f"{kind} export written to {safe(path)}")
    if args.save:
        with CaseStore() as store:
            for case in store.save_result(result, min_tier=args.save_min_tier):
                err_console.print(f"Case #{case['id']} {case['action']}: {safe(case['title'])}")

    if args.json:
        print_json(result)
    else:
        render_result(result, min_tier=args.min_tier, limit=args.limit)
    if args.fail_on and any(at_least(i["priority_tier"], args.fail_on) for i in result["incidents"]):
        return EXIT_FINDINGS
    return EXIT_OK


def render_result(result: dict[str, Any], min_tier: str = "P3", limit: int = 15) -> None:
    stats = result["stats"]
    tiers = "   ".join(
        f"[{TIER_STYLE[t] if stats['incident_tiers'][t] else 'dim'}]{t} {stats['incident_tiers'][t]}[/]" for t in TIERS
    )
    console.print(
        f"\n[bold]{stats['events']}[/bold] events, [bold]{stats['alerts']}[/bold] alerts, "
        f"[bold]{stats['incidents']}[/bold] incidents     {tiers}\n"
    )
    if stats["skipped"]:
        console.print(f"[yellow]{stats['skipped']} input line(s) skipped[/yellow], first: {safe(result['skipped'][0])}\n")

    visible = [i for i in result["incidents"] if at_least(i["priority_tier"], min_tier)]
    if visible:
        table = Table(box=box.SIMPLE_HEAD, expand=True, pad_edge=False)
        table.add_column("Tier", width=4)
        table.add_column("Score", justify="right", width=5)
        table.add_column("Incident", ratio=3)
        table.add_column("ATT&CK", ratio=2)
        table.add_column("Events", justify="right", width=6)
        for incident in visible[:limit]:
            style = TIER_STYLE[incident["priority_tier"]]
            techniques = incident["techniques"]
            names = "\n".join(f"{t['technique_id']} {t['technique']}" for t in techniques[:3])
            if len(techniques) > 3:
                names += f"\n+{len(techniques) - 3} more"
            table.add_row(
                f"[{style}]{incident['priority_tier']}[/]",
                str(incident["priority_score"]),
                f"{safe(incident['title'])}\n[dim]{incident['id']}[/dim]",
                safe(names) or "[dim]none[/dim]",
                str(incident["event_count"]),
            )
        console.print(table)
        _render_top(visible[0], result)
    hidden = len(result["incidents"]) - min(len(visible), limit)
    if hidden:
        console.print(f"[dim]{hidden} more incident(s): use --min-tier P4, --limit or --json to see them[/dim]\n")

    source = "written by Claude" if result["summary_source"] == "claude" else "generated offline"
    console.print(Panel(safe(result["summary"]), title=f"Summary ({source})", title_align="left", box=box.ROUNDED))


def _render_top(incident: dict[str, Any], result: dict[str, Any]) -> None:
    alerts = {a["id"]: a for a in result["alerts"]}
    lead = max((alerts[i] for i in incident["alert_ids"]), key=lambda a: a["priority_score"])
    lines = [f"[bold]{safe(incident['title'])}[/bold]", ""]
    lines += [f"[red]Attack chain:[/red] {escape(c['name'])}" for c in incident["attack_chains"]]
    lines.append("Why it scores " + str(incident["priority_score"]) + ":")
    for item in lead["score_breakdown"] + incident["score_breakdown"][1:]:
        lines.append(f"  {item['points']:+4d}  {safe(item['reason'])}")
    lines += ["", "Do next:"]
    lines += [f"  {n}. {escape(a)}" for n, a in enumerate(incident["recommended_actions"][:4], 1)]
    console.print(Panel("\n".join(lines), title="Most urgent", title_align="left", box=box.ROUNDED))
