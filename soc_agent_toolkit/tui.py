"""The interactive shell: load a file, ask questions, use /commands."""

from __future__ import annotations

import os
import shlex
import sys
from argparse import Namespace
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from prompt_toolkit import PromptSession
from prompt_toolkit.completion import CompleteEvent, Completer, Completion, PathCompleter
from prompt_toolkit.document import Document
from prompt_toolkit.formatted_text import HTML
from prompt_toolkit.history import FileHistory, InMemoryHistory
from prompt_toolkit.styles import Style
from rich import box
from rich.panel import Panel
from rich.table import Table

from . import __version__, ai, config, mascot
from .agent import Investigator
from .cli import build_parser, run
from .commands.analyze import execute, report_renderer
from .commands.common import EXIT_OK, InputError, console, err_console, safe, write_file
from .commands.investigate import ask
from .commands.system import ai_line, intel_line
from .commands.ui import ACCENT, action, analysis, error, hook, incident_detail
from .logging_setup import configure_logging

# Name -> (arguments, description). Everything here is typed with a slash.
COMMANDS: dict[str, tuple[str, str]] = {
    "analyze": ("FILE...", "Find and rank the incidents in log files"),
    "incidents": ("", "Show the loaded incidents again"),
    "incident": ("NUMBER or ID", "Show one incident in full"),
    "report": ("FILE.html or .md", "Write a report of the loaded analysis"),
    "watch": ("FILE", "Follow a log and alert on incidents"),
    "enrich": ("INDICATOR", "Check an IP, domain or file hash"),
    "mitre": ('"TEXT"', "Map text to MITRE ATT&CK"),
    "cases": ("list | show ID | update ID", "Track incidents across runs"),
    "rules": ("list | test FILE | check PATH", "Work with Sigma rules"),
    "setup": ("", "Choose an AI provider and enter API keys"),
    "model": ("[PROVIDER [MODEL]]", "Show or change the AI model"),
    "keys": ("list | set NAME | remove NAME", "Manage API keys"),
    "status": ("", "Show version and integrations"),
    "doctor": ("", "Check that everything works"),
    "clear": ("", "Clear the screen and forget the loaded analysis"),
    "help": ("", "Show the commands"),
    "exit": ("", "Leave"),
}
_FILE_COMMANDS = {"analyze", "watch", "report", "rules"}


class _Completer(Completer):
    """Commands after a slash, then file names."""

    def __init__(self) -> None:
        self._paths = PathCompleter(expanduser=True)

    def get_completions(self, document: Document, event: CompleteEvent) -> Iterable[Completion]:
        text = document.text_before_cursor
        if text.startswith("/") and " " not in text:
            for name, (arguments, description) in COMMANDS.items():
                if name.startswith(text[1:]):
                    yield Completion(
                        f"/{name}", start_position=-len(text), display=f"/{name} {arguments}", display_meta=description
                    )
        elif text.startswith("/") and text[1:].split(" ")[0] in _FILE_COMMANDS:
            word = text.rsplit(" ", 1)[-1]
            yield from self._paths.get_completions(Document(word, len(word)), event)


def _split(line: str) -> list[str]:
    """Split like a shell, but leave the backslashes of Windows paths alone."""
    if os.name == "nt":
        return [part.strip("\"'") for part in shlex.split(line, posix=False)]
    return shlex.split(line)


def _existing_file(line: str) -> str | None:
    """The path, when the input is nothing but a file, typed or dropped into the window."""
    try:
        parts = _split(line)
    except ValueError:
        return None
    for candidate in ([parts[0]] if len(parts) == 1 else []) + [line]:
        try:
            if Path(candidate).expanduser().is_file():
                return candidate
        except OSError:
            continue
    return None


class Shell:
    def __init__(self) -> None:
        self.result: dict[str, Any] | None = None
        self._investigator: Investigator | None = None
        self._offline = False
        self._parser = build_parser()
        self._session: PromptSession[str] | None = None
        self._handlers: dict[str, Callable[[list[str]], None]] = {
            "analyze": self._analyze,
            "incidents": self._incidents,
            "incident": self._incident,
            "report": self._report,
            "clear": self._clear,
            "help": lambda _: show_help(),
        }

    def load(self, result: dict[str, Any], offline: bool = False) -> None:
        self.result, self._investigator, self._offline = result, None, offline

    # --- Input ---

    def _read(self) -> str:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            return console.input("> ")
        if self._session is None:
            self._session = PromptSession(
                history=self._history(),
                completer=_Completer(),
                complete_while_typing=True,
                style=Style.from_dict({"prompt": f"{ACCENT} bold", "bottom-toolbar": "noreverse #888888",
                                       "completion-menu": "bg:#1f2430 #c8ccd4", "completion-menu.completion.current": f"bg:{ACCENT} #101418",
                                       "completion-menu.meta.completion": "bg:#1f2430 #888888",
                                       "completion-menu.meta.completion.current": f"bg:{ACCENT} #101418"}),
            )
        console.print()
        console.rule(style="dim")
        return self._session.prompt([("class:prompt", "❯ ")], bottom_toolbar=self._toolbar)

    @staticmethod
    def _history() -> FileHistory | InMemoryHistory:
        """Questions can name hosts and people, so the file is created for its owner only."""
        path = Path(config.CASES_DB_PATH).parent / "history"
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        except OSError:
            return InMemoryHistory()
        return FileHistory(str(path))

    def _toolbar(self) -> HTML:
        loaded = f"{self.result['stats']['incidents']} incidents loaded" if self.result else "no file loaded"
        try:
            chosen = ai.selection()
        except ai.AIError:
            chosen = None
        model = (chosen.model or "no model") if chosen else "AI off"
        return HTML("  / for commands  ·  {}  ·  {}").format(loaded, model)

    def run(self) -> int:
        interrupted = False
        while True:
            try:
                line = self._read().strip()
            except EOFError:
                break
            except KeyboardInterrupt:
                if interrupted:
                    break
                interrupted = True
                console.print("[dim]  Press Ctrl+C again to leave[/dim]")
                continue
            interrupted = False
            if line in ("exit", "quit", "/exit", "/quit"):
                break
            if not line:
                continue
            try:
                self.handle(line)
            except (InputError, ai.AIError, ValueError) as exc:
                error(exc)
            except KeyboardInterrupt:
                console.print("[yellow]  Stopped[/yellow]")
        console.print("[dim]  Goodbye[/dim]")
        return EXIT_OK

    def handle(self, line: str) -> None:
        """Run one line: a file to analyze, a /command, or a question."""
        path = _existing_file(line)
        if path:
            self._analyze([path])
        elif line in ("help", "?"):
            show_help()
        elif line.startswith("/"):
            name, *arguments = _split(line[1:]) or [""]
            if name in self._handlers:
                self._handlers[name](arguments)
            elif name in COMMANDS:
                self._command([name, *arguments])
            else:
                raise InputError(f"Unknown command /{name}. Type /help for the list.")
        else:
            self._question(line)

    # --- Commands ---

    def _parse(self, argv: list[str]) -> Namespace | None:
        try:
            return self._parser.parse_args(argv)
        except SystemExit:  # argparse has already printed help or the error
            return None

    def _command(self, argv: list[str]) -> None:
        args = self._parse(argv)
        if args is not None:
            run(args)
            if argv[0] in ("setup", "model", "keys"):
                self._investigator = None  # continue with the new provider

    def _analyze(self, arguments: list[str]) -> None:
        # The conversation answers questions, so no automatic summary that costs tokens.
        args = self._parse(["analyze", "--no-ai", *(os.path.expanduser(a) for a in arguments)])
        if args is not None:
            self.load(execute(args, more="/incidents shows them"), offline=args.offline)
            hint = "Ask a question, or /report FILE.html" if ai.available() else "/report FILE.html, /setup to ask questions"
            console.print(f"[dim]  {hint}[/dim]")

    def _need_result(self) -> dict[str, Any]:
        if self.result is None:
            raise InputError("Load a file first: /analyze FILE, or just type its path.")
        return self.result

    def _incidents(self, _: list[str]) -> None:
        result = self._need_result()
        action("Incidents")
        analysis(result, min_tier="P4", limit=50, summary=False)

    def _incident(self, arguments: list[str]) -> None:
        result = self._need_result()
        wanted = arguments[0].upper() if arguments else "1"
        incidents = result["incidents"]
        for position, incident in enumerate(incidents, 1):
            if wanted in (str(position), incident["id"]):
                incident_detail(incident, {a["id"]: a for a in result["alerts"]})
                return
        raise InputError(f"There is no incident {wanted}. There are {len(incidents)}, 1 is the most urgent.")

    def _report(self, arguments: list[str]) -> None:
        result = self._need_result()
        if len(arguments) != 1:
            raise InputError("Give one file name: /report incident.html")
        path = os.path.expanduser(arguments[0])
        renderer = report_renderer(path)
        action("Report", path)
        write_file(path, renderer(result))
        hook("Written")

    def _clear(self, _: list[str]) -> None:
        self.result = self._investigator = None
        console.clear()
        show_welcome()

    def _question(self, question: str) -> None:
        result = self._need_result()
        if self._investigator is None:
            chosen = ai.selection()
            if self._offline and chosen and not chosen.is_local:
                raise InputError("This file was analyzed with --offline. Analyze it without, or use a local model.")
            self._investigator = Investigator(result, allow_lookups=not self._offline)
        ask(self._investigator, question)


def show_welcome() -> None:
    info = Table.grid(padding=(0, 1, 0, 0))
    info.add_row(f"[bold {ACCENT}]SOC Agent[/] [dim]v{__version__}[/dim]")
    info.add_row("From raw logs to explained incidents")
    info.add_row("")
    info.add_row(f"[dim]AI     [/dim] {ai_line()}")
    info.add_row(f"[dim]Intel  [/dim] {intel_line()}")
    info.add_row(f"[dim]Folder [/dim] {safe(Path.cwd())}")
    layout = Table.grid(padding=(0, 3, 0, 0))
    # Without colors the drawing would be a solid block.
    if console.color_system and console.width >= 60:
        layout.add_row(mascot.render(), info)
    else:
        layout.add_row(info)
    console.print(Panel(layout, box=box.ROUNDED, border_style=ACCENT, padding=(1, 2), expand=False))
    first = "/setup" if not ai.available() else "/analyze FILE"
    console.print(
        f"\n[dim]  Type a file name to analyze it, or[/dim] {first}[dim]. /help lists the commands.[/dim]\n"
        "[dim]  by ByteBreakerGhost / Maulana Yasyfa'u Al Azhiim Yudho Leksono[/dim]"
    )


def show_help() -> None:
    action("Commands")
    table = Table.grid(padding=(0, 3, 0, 0))
    for name, (arguments, description) in COMMANDS.items():
        table.add_row(f"[{ACCENT}]/{name}[/] [dim]{safe(arguments)}[/dim]", description)
    hook(table)
    hook("\n[dim]Anything else is a question about the loaded file. Commands accept -h.[/dim]", first=False)


def run_interactive() -> int:
    configure_logging()
    try:
        show_welcome()
    except ai.AIError as exc:
        err_console.print(f"[red]Error:[/red] {safe(exc)}")
    return Shell().run()
