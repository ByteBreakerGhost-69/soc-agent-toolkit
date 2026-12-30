"""The look of the CLI: a dot for each thing that happened, a hook for what came of it."""

from __future__ import annotations

import sys
from typing import Any

from rich.console import RenderableType
from rich.markdown import Markdown
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from ..scoring import TIERS, at_least
from .common import CONTROL_RE, TIER_STYLE, console, safe

ACCENT = "#5fb3a1"
_unicode = (sys.stdout.encoding or "").lower().startswith("utf")
DOT, HOOK, ARROW = ("⏺", "⎿", "→") if _unicode else ("*", "|_", "->")
BAR_FULL, BAR_EMPTY = ("█", "░") if _unicode else ("#", ".")
MAX_TIMELINE = 9


def _row(mark: str, body: RenderableType, width: int) -> Table:
    grid = Table.grid(expand=True)
    grid.add_column(width=width, no_wrap=True)
    grid.add_column(ratio=1, overflow="fold")
    grid.add_row(mark, body)
    return grid


def dot(body: RenderableType, style: str = ACCENT) -> None:
    """A top-level line: ``⏺ body``. Strings are Rich markup, so escape log content."""
    console.print()
    console.print(_row(f"[{style}]{DOT}[/]", body, 2))


def hook(body: RenderableType, first: bool = True) -> None:
    """A result below a dot: ``  ⎿  body``."""
    console.print(_row(f"  [dim]{HOOK}[/dim]" if first else "", body, 5))


def action(name: str, detail: Any = "") -> None:
    """Something the toolkit is doing, such as ``⏺ Analyze(alerts.json)``."""
    dot(f"[bold]{escape(name)}[/bold]" + (f"({safe(detail)})" if detail else ""))


def error(message: Any) -> None:
    hook(f"[red]{safe(message)}[/red]")


def answer(text: str) -> None:
    """A reply of the model, as Markdown. Links stay plain text: a log could have planted them."""
    dot(Markdown(CONTROL_RE.sub(" ", text), hyperlinks=False), style="default")


def tier_counts(counts: dict[str, int]) -> str:
    return "  ".join(f"[{TIER_STYLE[t] if counts[t] else 'dim'}]{t} {counts[t]}[/]" for t in TIERS)


def _bar(score: int, style: str, width: int = 20) -> str:
    filled = round(score / 100 * width)
    return f"[{style}]{BAR_FULL * filled}[/][dim]{BAR_EMPTY * (width - filled)}[/dim]"


def _join(values: list[str], limit: int = 4) -> str:
    more = f" +{len(values) - limit}" if len(values) > limit else ""
    return safe(", ".join(values[:limit])) + more


def _entities(incident: dict[str, Any]) -> str:
    entities = incident["entities"]
    parts = [
        f"[dim]{label}[/dim] {_join(entities[key])}"
        for label, key in (("hosts", "hosts"), ("accounts", "users"), ("from", "external_ips"))
        if entities[key]
    ]
    return "   ".join(parts)


def _timeline(incident: dict[str, Any], alerts: dict[str, dict[str, Any]]) -> Table:
    members = [alerts[alert_id] for alert_id in incident["alert_ids"]]
    # Keep the most urgent ones when there are too many, but show them in order.
    chosen = sorted(members, key=lambda a: -a["priority_score"])[:MAX_TIMELINE]
    chosen.sort(key=lambda a: (a.get("first_seen") is None, a.get("first_seen") or ""))
    table = Table.grid(padding=(0, 2, 0, 0), expand=True)
    table.add_column(no_wrap=True, style="dim")
    table.add_column(ratio=1, overflow="fold")
    table.add_column(no_wrap=True, style="dim")
    for alert in chosen:
        count = f" [dim]×{alert['occurrence_count']}[/dim]" if alert["occurrence_count"] > 1 else ""
        techniques = " ".join(t["technique_id"] for t in (alert.get("mitre") or [])[:2])
        when = (alert.get("first_seen") or "")[5:16].replace("T", " ") or "-"
        table.add_row(when, f"[{TIER_STYLE[alert['priority_tier']]}]{safe(alert['signature'])}[/]{count}", techniques)
    if len(members) > len(chosen):
        table.add_row("", f"[dim]{len(members) - len(chosen)} less urgent alert(s) not shown[/dim]", "")
    return table


def incident_detail(incident: dict[str, Any], alerts: dict[str, dict[str, Any]]) -> None:
    style = TIER_STYLE[incident["priority_tier"]]
    dot(f"[{style}]{incident['priority_tier']}[/] [bold]{safe(incident['title'])}[/bold]", style=style)
    hook(f"{_bar(incident['priority_score'], style)} [bold]{incident['priority_score']}[/bold]/100   [dim]{incident['id']}[/dim]")
    if _entities(incident):
        hook(_entities(incident), first=False)
    for chain in incident["attack_chains"]:
        if chain["confirmed"]:
            hook(f"[red]Attack chain:[/red] {escape(chain['name'])}", first=False)
        else:
            hook(f"[yellow]Possible chain:[/yellow] {escape(chain['name'])} [dim]({chain['order_note']})[/dim]", first=False)
    for note in incident["assumptions"]:
        hook(f"[dim]Assumed: {safe(note)}[/dim]", first=False)
    hook("", first=False)
    hook(_timeline(incident, alerts), first=False)

    lead = max((alerts[i] for i in incident["alert_ids"]), key=lambda a: a["priority_score"])
    reasons = [i for i in lead["score_breakdown"] + incident["score_breakdown"][1:]]
    hook("", first=False)
    hook("[bold]Why it scores " + str(incident["priority_score"]) + "[/bold]", first=False)
    hook("\n".join(f"[dim]{item['points']:+4d}[/dim]  {safe(item['reason'])}" for item in reasons), first=False)
    hook("", first=False)
    if incident["techniques"]:
        hook("[bold]Evidence for ATT&CK techniques[/bold]", first=False)
        evidence = Table.grid(padding=(0, 2, 0, 0), expand=True)
        evidence.add_column(no_wrap=True)
        evidence.add_column(no_wrap=True, style="dim")
        evidence.add_column(ratio=1, overflow="fold")
        for entry in incident["techniques"][:6]:
            reason = entry["evidence"][0]["reason"] if entry.get("evidence") else ""
            evidence.add_row(entry["technique_id"], f"{entry.get('basis')}, {entry.get('confidence')}", safe(reason))
        hook(evidence, first=False)
        hook("", first=False)
    hook("[bold]Do next[/bold]", first=False)
    steps = Table.grid(padding=(0, 1, 0, 0))
    for number, step in enumerate(incident["recommended_actions"][:4], 1):
        steps.add_row(f"[{ACCENT}]{number}.[/]", escape(step))
    hook(steps, first=False)


def incident_line(incident: dict[str, Any]) -> None:
    style = TIER_STYLE[incident["priority_tier"]]
    dot(
        f"[{style}]{incident['priority_tier']} {incident['priority_score']:>3}[/]  {safe(incident['title'])}"
        f"  [dim]{incident['id']}[/dim]",
        style=style,
    )
    hook(f"[dim]{ARROW}[/dim] {escape(incident['recommended_actions'][0])}")


def analysis(result: dict[str, Any], min_tier: str = "P3", limit: int = 15, summary: bool = True, more: str = "use --min-tier P4, --limit or --json to see them") -> None:
    """The whole result: numbers, the most urgent incidents in detail, the rest in short."""
    stats = result["stats"]
    hook(
        f"[bold]{stats['events']}[/bold] events {ARROW} [bold]{stats['alerts']}[/bold] alerts {ARROW} "
        f"[bold]{stats['incidents']}[/bold] incidents   {tier_counts(stats['incident_tiers'])}"
    )
    if stats["skipped"]:
        hook(f"[yellow]{stats['skipped']} line(s) skipped[/yellow], first: {safe(result['skipped'][0])}", first=False)

    alerts = {a["id"]: a for a in result["alerts"]}
    visible = [i for i in result["incidents"] if at_least(i["priority_tier"], min_tier)][:limit]
    for position, incident in enumerate(visible):
        if position == 0 or (incident["priority_tier"] == "P1" and position < 3):
            incident_detail(incident, alerts)
        else:
            incident_line(incident)
    hidden = len(result["incidents"]) - len(visible)
    if hidden:
        console.print(f"\n[dim]  {hidden} more incident(s): {more}[/dim]")

    # The offline summary only repeats what is above.
    if summary and result["summary_source"] != "offline":
        answer(result["summary"])
    console.print()


def plain(text: str) -> Text:
    return Text(CONTROL_RE.sub(" ", text))
