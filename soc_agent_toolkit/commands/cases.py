"""soc-agent cases: track incidents across runs."""

from __future__ import annotations

from argparse import Namespace

from rich import box
from rich.table import Table

from ..cases import CaseError, CaseStore
from .common import EXIT_FINDINGS, EXIT_OK, TIER_STYLE, InputError, console, print_json, safe


def cmd_cases(args: Namespace) -> int:
    with CaseStore() as store:
        try:
            if args.cases_command == "list":
                return _list(store, args)
            if args.cases_command == "show":
                return _show(store, args)
            if args.cases_command == "verify":
                return _verify(store)
            case = store.update(
                args.id, status=args.status, verdict=args.verdict, assignee=args.assignee, note=args.note
            )
        except CaseError as exc:
            raise InputError(str(exc)) from exc
        console.print(f"Case #{case['id']} is {case['status']}" + (f" ({case['verdict']})" if case["verdict"] else ""))
        return EXIT_OK


def _verify(store: CaseStore) -> int:
    problems = store.verify()
    for problem in problems:
        console.print(f"[red]{safe(problem)}[/red]")
    if not problems:
        console.print("[green]The case history is complete and unchanged.[/green]")
    return EXIT_FINDINGS if problems else EXIT_OK


def _list(store: CaseStore, args: Namespace) -> int:
    cases = store.list(status=args.status, min_tier=args.min_tier)
    if args.json:
        print_json(cases)
        return EXIT_OK
    if not cases:
        console.print("No cases. 'soc-agent analyze FILE --save' opens one for every P1 and P2 incident.")
        return EXIT_OK
    table = Table(box=box.SIMPLE_HEAD, pad_edge=False, expand=True)
    for name, options in (
        ("#", {"justify": "right"}), ("Tier", {}), ("Score", {"justify": "right"}), ("Title", {"ratio": 1}),
        ("Status", {}), ("Assignee", {}), ("Updated", {"no_wrap": True}),
    ):  # fmt: skip
        table.add_column(name, **options)  # type: ignore[arg-type]
    for case in cases:
        status = case["status"] + (f" ({case['verdict']})" if case["verdict"] else "")
        table.add_row(
            str(case["id"]), f"[{TIER_STYLE[case['tier']]}]{case['tier']}[/]", str(case["score"]), safe(case["title"]),
            status, safe(case["assignee"] or "-"), case["updated_at"][:16].replace("T", " "),
        )  # fmt: skip
    console.print(table)
    return EXIT_OK


def _show(store: CaseStore, args: Namespace) -> int:
    case = store.get(args.id)
    if args.json:
        print_json(case)
        return EXIT_OK
    incident = case["incident"]
    console.print(f"\n[bold]Case #{case['id']}: {safe(case['title'])}[/bold]")
    console.print(
        f"[{TIER_STYLE[case['tier']]}]{case['tier']} {case['score']}[/]  {case['status']}"
        f"  verdict: {case['verdict'] or 'none'}  assignee: {safe(case['assignee'] or 'none')}"
    )
    for label, values in incident["entities"].items():
        if values:
            console.print(f"{label.replace('_', ' ').capitalize()}: {safe(', '.join(values[:15]))}")
    if incident["techniques"]:
        console.print("ATT&CK: " + ", ".join(f"{t['technique_id']} {t['technique']}" for t in incident["techniques"]))
    console.print("\nRecommended actions")
    for number, action in enumerate(incident["recommended_actions"], 1):
        console.print(f"  {number}. {safe(action)}")
    console.print("\nHistory")
    for event in case["events"]:
        console.print(f"  [dim]{event['at'][:16].replace('T', ' ')}[/dim] {safe(event['text'])} [dim]{safe(event['actor'])}[/dim]")
    return EXIT_OK
