"""soc-agent evaluate: precision and recall on labeled scenarios."""

from __future__ import annotations

from argparse import Namespace

from .. import evaluate
from .common import EXIT_FINDINGS, EXIT_OK, InputError, load_ruleset, print_json, safe
from .ui import action, hook


def cmd_evaluate(args: Namespace) -> int:
    try:
        scenarios = evaluate.load_dataset(args.dataset)
    except evaluate.DatasetError as exc:
        raise InputError(str(exc)) from exc
    result = evaluate.evaluate(scenarios, load_ruleset(args), args.threshold)
    if args.json:
        print_json(result)
    else:
        _show(result, args.dataset)
    below = (args.min_recall is not None and (result["recall"] or 0) < args.min_recall) or (
        args.min_precision is not None and (result["precision"] or 0) < args.min_precision
    )
    return EXIT_FINDINGS if below else EXIT_OK


def _show(result: dict, name: str) -> None:
    def percent(value: float | None) -> str:
        return "-" if value is None else f"{value:.1%}"

    counts, tiers, cap = result["confusion"], result["tiers"], result["score_cap"]
    action("Evaluate", name)
    hook(f"{result['scenarios']} scenarios, detected means {result['threshold']} or higher")
    rows = [
        f"precision            {percent(result['precision'])}",
        f"recall               {percent(result['recall'])}",
        f"false positive rate  {percent(result['false_positive_rate'])}   [dim]{counts['fp']} of {counts['fp'] + counts['tn']} benign[/dim]",
        f"false negative rate  {percent(result['false_negative_rate'])}   [dim]{counts['fn']} of {counts['fn'] + counts['tp']} malicious[/dim]",
        "",
        "                " + "  ".join(f"{t:>3}" for t in tiers["benign"]),
        *(f"{label:<15} " + "  ".join(f"{n:>3}" for n in counts.values()) for label, counts in tiers.items()),
        "",
        f"scores cut off at 100  {cap['capped']} of {cap['alerts']} alerts",
        f"wrong grouping         {len(result['grouping']['wrong'])} of {result['grouping']['checked']} scenarios",
    ]
    hook("\n".join(rows), first=False)
    for error in result["errors"]:
        kind = "missed" if error["outcome"] == "fn" else "false alarm"
        hook(f"[yellow]{kind}[/yellow] {safe(error['name'])} [dim]{error['tier']} {error['score']}[/dim]", first=False)
    for wrong in result["grouping"]["wrong"]:
        hook(f"[yellow]grouping[/yellow] {safe(wrong['name'])}: {wrong['found']} incidents, expected {wrong['expected']}", first=False)
