"""soc-agent investigate: ask a language model about an analysis."""

from __future__ import annotations

from argparse import Namespace
from typing import Any

from .. import ai, network
from ..agent import Investigator
from .analyze import analyze, announce_ai
from .common import EXIT_OK, EXIT_RUNTIME_ERROR, InputError, err_console
from .ui import action, analysis, answer, error, hook


def show_tool(name: str, arguments: dict[str, Any]) -> None:
    """Show what the model looks at, as in ``⏺ Get alert(6024b85d4948)``."""
    action(name.replace("_", " ").capitalize(), ", ".join(str(v) for v in arguments.values()))


def ask(investigator: Investigator, question: str, offline: bool = False) -> int:
    try:
        with err_console.status("Thinking"), network.offline(offline):
            reply = investigator.ask(question, on_tool=show_tool)
    except (ai.AIError, network.OfflineError) as exc:
        action("Ask")
        error(exc)
        return EXIT_RUNTIME_ERROR
    answer(reply)
    return EXIT_OK


def cmd_investigate(args: Namespace) -> int:
    reason = ai.problem()
    if reason:
        raise InputError(f"{reason} 'soc-agent analyze' works without AI.")
    announce_ai(args.offline, question=True)
    action("Analyze", ", ".join(args.input))
    result = analyze(args)
    if not args.question:
        from ..tui import Shell

        analysis(result, limit=8)
        shell = Shell()
        shell.load(result, offline=args.offline, announced=True)
        return shell.run()
    stats = result["stats"]
    hook(f"{stats['events']} events, {stats['incidents']} incidents")
    return ask(Investigator(result, allow_lookups=not (args.offline or args.no_lookups)), args.question, args.offline)
