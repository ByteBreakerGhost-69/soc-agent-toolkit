"""soc-agent analyze: the full pipeline over one or more files."""

from __future__ import annotations

from argparse import Namespace
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import export, pipeline, report
from ..cases import CaseStore
from ..scoring import at_least
from .common import (
    EXIT_FINDINGS,
    EXIT_OK,
    InputError,
    err_console,
    load_ruleset,
    print_json,
    read_assets,
    read_events,
    safe,
    write_file,
)
from .ui import action, analysis

_REPORT_RENDERERS: dict[str, Callable[[dict[str, Any]], str]] = {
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


def execute(args: Namespace, **view: Any) -> dict[str, Any]:
    """Analyze, write the requested files, show the result and return it."""
    # Check the output options first: a typo must not cost a whole analysis.
    exports = _parse_exports(args.export)
    for path in args.report or []:
        report_renderer(path)

    if not args.json:
        action("Analyze", ", ".join(args.input))
    result = analyze(args, use_ai=not args.no_ai)
    if args.json:
        print_json(result)
    else:
        analysis(result, min_tier=args.min_tier, limit=args.limit, **view)

    written = [(f"Report written to {path}", path, report_renderer(path)) for path in args.report or []]
    written += [(f"{kind} export written to {path}", path, export.EXPORTERS[kind]) for kind, path in exports]
    for message, path, renderer in written:
        write_file(path, renderer(result))
        err_console.print(f"  {safe(message)}")
    if args.save:
        with CaseStore() as store:
            for case in store.save_result(result, min_tier=args.save_min_tier):
                err_console.print(f"  Case #{case['id']} {case['action']}: {safe(case['title'])}")
    return result


def report_renderer(path: str) -> Callable[[dict[str, Any]], str]:
    renderer = _REPORT_RENDERERS.get(Path(path).suffix.lower())
    if renderer is None:
        raise InputError("--report expects a file name ending in .html or .md")
    return renderer


def cmd_analyze(args: Namespace) -> int:
    result = execute(args)
    if args.fail_on and any(at_least(i["priority_tier"], args.fail_on) for i in result["incidents"]):
        return EXIT_FINDINGS
    return EXIT_OK
