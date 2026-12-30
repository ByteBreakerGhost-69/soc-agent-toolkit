"""Shared by all commands: exit codes, input reading and safe terminal output."""

from __future__ import annotations

import gzip
import json
import os
import re
import sys
import zlib
from argparse import Namespace
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape

from .. import parser, sigma

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INPUT_ERROR = 2
EXIT_RUNTIME_ERROR = 3

TIER_STYLE = {"P1": "bold red", "P2": "bold yellow", "P3": "cyan", "P4": "dim"}
CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

console = Console(highlight=False)
err_console = Console(stderr=True, highlight=False)


class InputError(ValueError):
    """Bad input from the user; shown without a traceback."""


def safe(value: Any) -> str:
    """Make log content harmless for the terminal and for Rich markup."""
    return escape(CONTROL_RE.sub(" ", "" if value is None else str(value)))


def print_json(data: Any) -> None:
    sys.stdout.write(json.dumps(data, ensure_ascii=False, indent=2, default=str) + "\n")


def _decode(data: bytes, name: str) -> str:
    if data[:2] == b"\x1f\x8b":
        try:
            data = gzip.decompress(data)
        except (OSError, EOFError, zlib.error) as exc:
            raise InputError(f"{name} is not a valid gzip file") from exc
    if data.startswith(b"ElfFile\x00"):
        raise InputError(
            f"{name} is a binary EVTX file. Export it first, for example in PowerShell: "
            f"Get-WinEvent -Path {Path(name).name} | Select-Object * | ConvertTo-Json -Depth 5 > events.json"
        )
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):  # Windows PowerShell writes UTF-16
        return data.decode("utf-16", "replace")
    if b"\x00" in data[:4096]:
        raise InputError(f"{name} looks like a binary file")
    return data.decode("utf-8-sig", "replace")


def read_text(path: str) -> str:
    if path != "-" and os.path.isdir(path):  # Windows would report "permission denied"
        raise InputError(f"Expected a file but got a directory: {path}")
    try:
        data = sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()
    except FileNotFoundError as exc:
        raise InputError(f"File not found: {path}") from exc
    except IsADirectoryError as exc:
        raise InputError(f"Expected a file but got a directory: {path}") from exc
    except OSError as exc:
        raise InputError(f"Cannot read {path}: {exc.strerror}") from exc
    return _decode(data, "stdin" if path == "-" else path)


def read_events(paths: list[str]) -> parser.ParseResult:
    """Parse all input files into one result."""
    parsed = parser.merge_results(parser.parse_events(read_text(path)) for path in paths)
    if not parsed.alerts:
        reason = f": {parsed.skipped[0]}" if parsed.skipped else ""
        raise InputError(f"No events found in {', '.join(paths)}{reason}")
    return parsed


def read_assets(path: str | None) -> dict[str, int] | None:
    """Read {"ip or host or user": weight}."""
    if not path:
        return None
    try:
        data = json.loads(read_text(path))
    except json.JSONDecodeError as exc:
        raise InputError(f"{path} is not valid JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise InputError(f"{path} must contain a JSON object of {{ip_or_host: weight}}")
    bad = [k for k, v in data.items() if isinstance(v, bool) or not isinstance(v, (int, float))]
    if bad:
        raise InputError(f"{path}: the weight of {bad[0]!r} is not a number")
    return data


def load_ruleset(args: Namespace) -> sigma.RuleSet:
    """Rules selected by --rules and --no-builtin-rules; warns about unusable ones."""
    try:
        ruleset = sigma.load_rules(args.rules or [], include_builtin=not args.no_builtin_rules)
    except FileNotFoundError as exc:
        raise InputError(f"Rules not found: {exc.args[0]}") from exc
    if ruleset.errors:
        path, reason = ruleset.errors[0]
        err_console.print(
            f"[yellow]{len(ruleset.errors)} Sigma rule(s) not loaded[/yellow], first: {safe(path)}: {safe(reason)}. "
            "Run 'soc-agent rules check PATH' for the full list."
        )
    return ruleset


def write_file(path: str, content: str) -> None:
    try:
        Path(path).write_text(content, encoding="utf-8", newline="\n")
    except OSError as exc:
        raise InputError(f"Cannot write {path}: {exc.strerror}") from exc
