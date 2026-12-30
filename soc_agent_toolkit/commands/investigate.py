"""soc-agent investigate: ask Claude about an analysis."""

from __future__ import annotations

from argparse import Namespace
from typing import Any

from ..agent import AgentError, Investigator
from ..summarizer import ai_available
from .analyze import analyze, render_result
from .common import EXIT_OK, EXIT_RUNTIME_ERROR, InputError, console, err_console, safe


def _show_tool(name: str, arguments: dict[str, Any]) -> None:
    detail = ", ".join(str(v) for v in arguments.values())
    err_console.print(f"[dim]· {name.replace('_', ' ')} {safe(detail)}[/dim]")


def cmd_investigate(args: Namespace) -> int:
    if not ai_available():
        raise InputError(
            "investigate needs a Claude API key in ANTHROPIC_API_KEY. 'soc-agent analyze' works without one."
        )
    result = analyze(args, use_ai=False)
    investigator = Investigator(result, allow_lookups=not args.offline)

    if args.question:
        try:
            answer = investigator.ask(args.question, on_tool=_show_tool)
        except AgentError as exc:
            err_console.print(f"[red]Error:[/red] {safe(exc)}")
            return EXIT_RUNTIME_ERROR
        console.print(safe(answer))
        return EXIT_OK

    render_result(result, limit=8)
    console.print("\nAsk about these incidents. An empty line or 'exit' ends the session.")
    while True:
        try:
            question = console.input("\n[bold cyan]question[/bold cyan] > ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if question.lower() in ("", "exit", "quit"):
            break
        try:
            console.print("\n" + safe(investigator.ask(question, on_tool=_show_tool)))
        except AgentError as exc:
            err_console.print(f"[red]Error:[/red] {safe(exc)}")
        except KeyboardInterrupt:
            err_console.print("[yellow]Stopped.[/yellow]")
            break
    return EXIT_OK
