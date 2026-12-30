"""Command-line interface: soc-agent."""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__, settings
from .ai import PROVIDERS, AIError
from .cases import STATUSES, VERDICTS
from .commands.analyze import cmd_analyze
from .commands.cases import cmd_cases
from .commands.common import EXIT_INPUT_ERROR, EXIT_OK, EXIT_RUNTIME_ERROR, InputError, err_console, safe
from .commands.evaluate import cmd_evaluate
from .commands.investigate import cmd_investigate
from .commands.lookup import cmd_enrich, cmd_mitre
from .commands.rules import cmd_rules
from .commands.setup import cmd_keys, cmd_model, cmd_setup
from .commands.system import cmd_config, cmd_doctor, cmd_status, cmd_version
from .commands.watch import cmd_watch
from .logging_setup import configure_logging, get_logger
from .network import OfflineError
from .scoring import TIERS

logger = get_logger(__name__)

_EPILOG = """examples:
  soc-agent analyze alerts.json
  soc-agent analyze auth.log edr.ndjson.gz --report incident.html --save
  cat events.json | soc-agent analyze - --json --offline
  soc-agent investigate alerts.json -q "Which host was compromised first?"
  soc-agent watch /var/log/auth.log --webhook https://hooks.slack.com/services/...
"""


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


def _add_rule_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--rules", action="append", metavar="PATH", help="extra Sigma rule file or directory (repeatable)")
    parser.add_argument("--no-builtin-rules", action="store_true", help="do not use the bundled Sigma rules")


def _add_analysis_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--assets", metavar="FILE", help="JSON object of IP, host or account to extra priority (0-25)")
    parser.add_argument("--offline", action="store_true", help="guarantee that nothing leaves this machine")
    parser.add_argument("--no-lookups", action="store_true", help="skip only the reputation providers")
    _add_rule_options(parser)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-agent",
        description="Turn raw security logs into prioritized, explained incidents.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"soc-agent {__version__}")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), help="default: WARNING")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    analyze = commands.add_parser("analyze", help="analyze log or alert files")
    analyze.add_argument("input", nargs="+", help="file(s) to analyze, plain or .gz; '-' reads stdin")
    _add_analysis_options(analyze)
    analyze.add_argument("--stix-mitre", action="store_true", help="also match names from the full ATT&CK dataset (50 MB download)")
    analyze.add_argument("--ai", action="store_true", help="let the chosen AI provider write a summary; sends redacted incident data")
    analyze.add_argument("--ai-preview", action="store_true", help="print exactly what --ai would send, and send nothing")
    analyze.add_argument("--json", action="store_true", help="print the complete result as JSON")
    analyze.add_argument("--report", action="append", metavar="FILE", help="write a report; .html or .md (repeatable)")
    analyze.add_argument("--export", action="append", metavar="FORMAT=FILE", help="stix, navigator or csv (repeatable)")
    analyze.add_argument("--save", action="store_true", help="open or update cases for the incidents")
    analyze.add_argument("--save-min-tier", choices=TIERS, default="P2", help="least urgent tier to save (default: P2)")
    analyze.add_argument("--min-tier", choices=TIERS, default="P3", help="least urgent tier to show (default: P3)")
    analyze.add_argument("--limit", type=int, default=15, help="incidents to show (default: 15)")
    analyze.add_argument("--fail-on", choices=TIERS, help="exit with code 1 when an incident reaches this tier")
    analyze.set_defaults(func=cmd_analyze)

    investigate = commands.add_parser("investigate", help="ask an AI model about the incidents in a file")
    investigate.add_argument("input", nargs="+", help="file(s) to analyze; '-' reads stdin (needs -q)")
    investigate.add_argument("-q", "--question", help="ask one question and exit")
    _add_analysis_options(investigate)
    investigate.set_defaults(func=cmd_investigate, stix_mitre=False)

    watch = commands.add_parser("watch", help="follow a log file and alert on incidents")
    watch.add_argument("file", help="log file with one event per line")
    _add_analysis_options(watch)
    watch.add_argument("--min-tier", choices=TIERS, default="P2", help="least urgent tier to report (default: P2)")
    watch.add_argument("--webhook", metavar="URL", help="Slack, Discord, Teams or JSON webhook (or $SOC_WEBHOOK_URL)")
    watch.add_argument("--save", action="store_true", help="open or update cases for reported incidents")
    watch.add_argument("--from-start", action="store_true", help="process existing content first")
    watch.add_argument("--state", metavar="FILE", help="remember the position, to continue after a restart")
    watch.add_argument("--metrics-interval", type=float, default=300, help="seconds between health reports, 0 for none (default: 300)")
    watch.add_argument("--interval", type=_positive_float, default=2.0, help="seconds between checks (default: 2)")
    watch.add_argument("--json", action="store_true", help="print incidents as JSON lines")
    watch.set_defaults(func=cmd_watch)

    cases = commands.add_parser("cases", help="track incidents across runs")
    case_commands = cases.add_subparsers(dest="cases_command", required=True, metavar="ACTION")
    case_list = case_commands.add_parser("list", help="list cases that are not closed")
    case_list.add_argument("--status", choices=(*STATUSES, "all"))
    case_list.add_argument("--min-tier", choices=TIERS, default="P4")
    case_list.add_argument("--json", action="store_true")
    case_show = case_commands.add_parser("show", help="show one case with its history")
    case_show.add_argument("id", type=int)
    case_show.add_argument("--json", action="store_true")
    case_update = case_commands.add_parser("update", help="change status, verdict or assignee, or add a note")
    case_update.add_argument("id", type=int)
    case_update.add_argument("--status", choices=STATUSES)
    case_update.add_argument("--verdict", choices=VERDICTS)
    case_update.add_argument("--assignee")
    case_update.add_argument("--note")
    case_commands.add_parser("verify", help="check that the case history was not changed")
    cases.set_defaults(func=cmd_cases)

    rules = commands.add_parser("rules", help="list, check and test Sigma rules")
    rule_commands = rules.add_subparsers(dest="rules_command", required=True, metavar="ACTION")
    rule_list = rule_commands.add_parser("list", help="list the active rules")
    rule_test = rule_commands.add_parser("test", help="show which rules match which events")
    rule_test.add_argument("input", nargs="+")
    for sub in (rule_list, rule_test):
        _add_rule_options(sub)
        sub.add_argument("--json", action="store_true")
    rule_check = rule_commands.add_parser("check", help="report rules that cannot be used, and why")
    rule_check.add_argument("paths", nargs="+")
    rule_check.add_argument("--json", action="store_true")
    rules.set_defaults(func=cmd_rules)

    evaluate = commands.add_parser("evaluate", help="measure precision and recall on labeled scenarios")
    evaluate.add_argument("dataset", help="JSON file or directory with labeled scenarios")
    evaluate.add_argument("--threshold", choices=TIERS, default="P2", help="tier that counts as detected (default: P2)")
    evaluate.add_argument("--min-recall", type=float, help="exit with code 1 below this value, 0 to 1")
    evaluate.add_argument("--min-precision", type=float, help="exit with code 1 below this value, 0 to 1")
    evaluate.add_argument("--json", action="store_true")
    _add_rule_options(evaluate)
    evaluate.set_defaults(func=cmd_evaluate)

    mitre = commands.add_parser("mitre", help="map text or a technique ID to MITRE ATT&CK")
    mitre.add_argument("text")
    mitre.add_argument("--stix-mitre", action="store_true", help="also match names from the full ATT&CK dataset")
    mitre.add_argument("--json", action="store_true")
    mitre.set_defaults(func=cmd_mitre)

    enrich = commands.add_parser("enrich", help="check the reputation of an IP, domain or file hash")
    enrich.add_argument("kind", nargs="?", choices=("auto", "ip", "domain", "hash"), default="auto")
    enrich.add_argument("indicator", help="defanged values such as evil[.]com are fine")
    enrich.set_defaults(func=cmd_enrich)

    commands.add_parser("setup", help="choose an AI provider and enter API keys").set_defaults(func=cmd_setup)

    keys = commands.add_parser("keys", help="save or remove API keys")
    key_commands = keys.add_subparsers(dest="keys_command", required=True, metavar="ACTION")
    key_commands.add_parser("list", help="show which keys are set").add_argument("--json", action="store_true")
    for name, text in (("set", "enter a key without showing it"), ("remove", "delete a saved key")):
        key_commands.add_parser(name, help=text).add_argument("service", choices=tuple(settings.KEY_VARS))
    keys.set_defaults(func=cmd_keys)

    model = commands.add_parser("model", help="show or change the AI provider and model")
    model.add_argument("provider", nargs="?", choices=tuple(PROVIDERS))
    model.add_argument("model", nargs="?", help="leave out to choose from a list")
    model.add_argument("--base-url", metavar="URL", help="address of an OpenAI-compatible server, for example https://host/v1")
    model.add_argument("--json", action="store_true")
    model.set_defaults(func=cmd_model)

    for name, func, text in (
        ("status", cmd_status, "show version and integrations"),
        ("config", cmd_config, "show all settings"),
        ("doctor", cmd_doctor, "check that everything works"),
    ):
        sub = commands.add_parser(name, help=text)
        sub.add_argument("--json", action="store_true")
        if name == "doctor":
            sub.add_argument("--network", action="store_true", help="also check that the providers are reachable")
        sub.set_defaults(func=func)
    commands.add_parser("version", help="show the version").set_defaults(func=cmd_version)
    return parser


def run(args: argparse.Namespace) -> int:
    """Run a parsed command and turn errors into messages and exit codes."""
    try:
        return args.func(args)
    except (InputError, AIError, OfflineError) as exc:
        err_console.print(f"[red]Error:[/red] {safe(exc)}")
        return EXIT_INPUT_ERROR
    except BrokenPipeError:  # soc-agent ... | head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return EXIT_OK
    except Exception as exc:
        logger.debug("Command failed", exc_info=True)
        err_console.print(
            f"[red]Unexpected error:[/red] {type(exc).__name__}: {safe(exc)}\n"
            "Run again with --log-level DEBUG for details."
        )
        return EXIT_RUNTIME_ERROR


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    for stream in (sys.stdout, sys.stderr):  # old Windows code pages cannot print every character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    if not argv:
        from .tui import run_interactive

        return run_interactive()
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level)
    try:
        return run(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
