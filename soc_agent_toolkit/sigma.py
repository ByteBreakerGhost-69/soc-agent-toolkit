"""Evaluate Sigma detection rules (https://sigmahq.io) against parsed events.

Supported: field and keyword selections, lists, wildcards, conditions with
and/or/not, parentheses and "1 of" / "all of", and the modifiers contains,
startswith, endswith, all, re (i, m, s), cased, cidr, exists, fieldref, windash,
lt, lte, gt, gte, base64, base64offset, wide, utf16le, utf16be, utf16.

A rule that needs anything else (aggregations, correlations, placeholders) is
rejected when it is loaded, with the reason. It never just silently fails to match.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .logging_setup import get_logger

logger = get_logger(__name__)

LEVELS = ("informational", "low", "medium", "high", "critical")


class SigmaError(ValueError):
    """The rule is malformed or uses an unsupported feature."""


# --- Event access -----------------------------------------------------------------------

# Sigma field -> names the same fact has elsewhere. Lower case.
_ALIASES: dict[str, tuple[str, ...]] = {
    "image": ("newprocessname", "process.executable", "@process"),
    "originalfilename": ("process.pe.original_file_name",),
    "commandline": ("processcommandline", "process.command_line", "@command_line"),
    "parentimage": ("parentprocessname", "process.parent.executable"),
    "parentcommandline": ("process.parent.command_line",),
    "user": ("subjectusername", "user.name", "@user"),
    "targetusername": ("user.name", "@user"),
    "ipaddress": ("source.ip", "@src_ip"),
    "sourceip": ("source.ip", "ipaddress", "@src_ip"),
    "destinationip": ("destination.ip", "@dest_ip"),
    "src_ip": ("source.ip", "sourceip", "@src_ip"),
    "dst_ip": ("destination.ip", "destinationip", "@dest_ip"),
    "computer": ("computername", "host.name", "@host"),
    "computername": ("computer", "host.name", "@host"),
    "eventid": ("event_id", "event.code", "winlog.event_id", "@event_id"),
    "queryname": ("dns.question.name", "query"),
    "query": ("queryname", "dns.question.name"),
    "provider_name": ("providername", "winlog.provider_name", "provider"),
}
_NORMALIZED = ("process", "command_line", "user", "src_ip", "dest_ip", "host", "event_id")


class _Event:
    def __init__(self, alert: dict[str, Any]) -> None:
        self.fields = {str(key).lower(): value for key, value in (alert.get("event") or {}).items()}
        for name in _NORMALIZED:
            if alert.get(name) is not None:
                self.fields[f"@{name}"] = alert[name]
        self.platform = alert.get("platform")
        self.text = str(alert.get("raw") or alert.get("message") or "")

    def values(self, name: str) -> list[Any]:
        for candidate in (name.lower(), *_ALIASES.get(name.lower(), ())):
            value = self.fields.get(candidate)
            if value is not None:
                return value if isinstance(value, list) else [value]
        return []


# --- Values and modifiers ---------------------------------------------------------------------

Matcher = Callable[[Any], bool]
_STRING_MODES = {"contains", "startswith", "endswith"}
_ENCODINGS = {"wide": "utf-16-le", "utf16le": "utf-16-le", "utf16be": "utf-16-be", "utf16": "utf-16"}
_COMPARISONS: dict[str, Callable[[float, float], bool]] = {
    "lt": lambda a, b: a < b,
    "lte": lambda a, b: a <= b,
    "gt": lambda a, b: a > b,
    "gte": lambda a, b: a >= b,
}
_KNOWN_MODIFIERS = (
    _STRING_MODES | _ENCODINGS.keys() | _COMPARISONS.keys()
    | {"all", "re", "i", "m", "s", "cased", "cidr", "exists", "fieldref", "windash", "base64", "base64offset"}
)  # fmt: skip


def _wildcard_to_regex(value: str) -> str:
    """Translate Sigma wildcards; a backslash escapes only *, ? and itself."""
    out, i = [], 0
    while i < len(value):
        char = value[i]
        if char == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append(".*" if char == "*" else "." if char == "?" else re.escape(char))
        i += 1
    return "".join(out)


def _string_matcher(value: str, mode: str | None, cased: bool, literal: bool = False) -> Matcher:
    body = re.escape(value) if literal else _wildcard_to_regex(value)
    prefix = "" if mode in ("contains", "endswith") else r"\A"
    suffix = "" if mode in ("contains", "startswith") else r"\Z"
    pattern = re.compile(prefix + body + suffix, re.DOTALL | (0 if cased else re.IGNORECASE))
    return lambda actual: pattern.search(str(actual)) is not None


def _dash_variants(value: str) -> list[str]:
    return [value] + [re.sub(r"(^|\s)[-/](?=\w)", rf"\g<1>{dash}", value) for dash in "-/–—―"]


def _offset_variants(data: bytes) -> list[str]:
    """The three ways ``data`` can appear inside a longer base64 string."""
    starts, ends = (0, 2, 3), (None, -3, -2)
    return [
        base64.b64encode(b" " * i + data).decode()[starts[i] : ends[(len(data) + i) % 3]] for i in range(3)
    ]


def _value_matcher(value: Any, modifiers: list[str]) -> Matcher:
    mode = next((m for m in modifiers if m in _STRING_MODES), None)
    if value is None:
        return lambda actual: actual in (None, "")
    if "re" in modifiers:
        flags = (re.I if "i" in modifiers else 0) | (re.M if "m" in modifiers else 0) | (re.S if "s" in modifiers else 0)
        try:
            pattern = re.compile(str(value), flags)
        except re.error as exc:
            raise SigmaError(f"invalid regular expression {value!r}: {exc}") from exc
        return lambda actual: pattern.search(str(actual)) is not None
    if "cidr" in modifiers:
        try:
            network = ipaddress.ip_network(str(value), strict=False)
        except ValueError as exc:
            raise SigmaError(f"invalid network {value!r}") from exc

        def in_network(actual: Any) -> bool:
            try:
                address = ipaddress.ip_address(str(actual))
            except ValueError:
                return False
            return address.version == network.version and address in network

        return in_network
    comparison = next((m for m in modifiers if m in _COMPARISONS), None)
    if comparison:
        try:
            expected = float(value)
        except (TypeError, ValueError) as exc:
            raise SigmaError(f"{comparison} needs a number, got {value!r}") from exc

        def compare(actual: Any) -> bool:
            try:
                return _COMPARISONS[comparison](float(actual), expected)
            except (TypeError, ValueError):
                return False

        return compare
    if isinstance(value, bool):
        return lambda actual: str(actual).lower() == str(value).lower()

    text = str(value)
    encoding = next((_ENCODINGS[m] for m in modifiers if m in _ENCODINGS), "utf-8")
    if "base64offset" in modifiers or "base64" in modifiers:
        data = text.encode(encoding)
        variants = (
            _offset_variants(data) if "base64offset" in modifiers else [base64.b64encode(data).decode()]
        )
        matchers = [_string_matcher(v, mode, cased=True, literal=True) for v in variants]
    else:
        variants = _dash_variants(text) if "windash" in modifiers else [text]
        matchers = [_string_matcher(v, mode, "cased" in modifiers) for v in dict.fromkeys(variants)]
    return lambda actual: any(matcher(actual) for matcher in matchers)


# --- Selections and conditions ----------------------------------------------------------------------

Predicate = Callable[[_Event], bool]


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _keyword_predicate(values: list[Any], require_all: bool, modifiers: list[str]) -> Predicate:
    if not {"contains", "startswith", "endswith", "re"} & set(modifiers):
        modifiers = [*modifiers, "contains"]
    matchers = [_value_matcher(v, modifiers) for v in values]
    combine = all if require_all else any
    return lambda event: combine(m(event.text) for m in matchers)


def _field_predicate(key: str, expected: Any) -> Predicate:
    name, *modifiers = str(key).split("|")
    unknown = set(modifiers) - _KNOWN_MODIFIERS
    if unknown:
        raise SigmaError(f"unsupported modifier: {', '.join(sorted(unknown))}")
    values = _as_list(expected)
    require_all = "all" in modifiers
    if not name:
        return _keyword_predicate(values, require_all, modifiers)
    if "exists" in modifiers:
        wanted = str(expected).lower() == "true"
        return lambda event: bool(event.values(name)) == wanted
    if "fieldref" in modifiers:
        mode = next((m for m in modifiers if m in _STRING_MODES), None)
        return lambda event: any(
            _string_matcher(str(other), mode, "cased" in modifiers, literal=True)(actual)
            for ref in values
            for other in event.values(str(ref))
            for actual in event.values(name)
        )
    if not values:
        raise SigmaError(f"empty list for field {name!r}")
    matchers = [_value_matcher(v, modifiers) for v in values]
    allows_null = any(v is None for v in values)
    combine = all if require_all else any

    def matches(event: _Event) -> bool:
        actual = event.values(name)
        if not actual:
            return allows_null
        return combine(any(matcher(a) for a in actual) for matcher in matchers)

    return matches


def _selection(definition: Any) -> Predicate:
    if isinstance(definition, dict):
        if not definition:
            raise SigmaError("empty selection")
        predicates = [_field_predicate(key, value) for key, value in definition.items()]
        return lambda event: all(p(event) for p in predicates)
    if isinstance(definition, list):
        if not definition:
            raise SigmaError("empty selection")
        maps = [_selection(item) for item in definition if isinstance(item, dict)]
        keywords = [item for item in definition if not isinstance(item, dict)]
        if keywords:
            maps.append(_keyword_predicate(keywords, False, []))
        return lambda event: any(p(event) for p in maps)
    return _keyword_predicate([definition], False, [])


_TOKEN_RE = re.compile(r"\s*(\(|\)|\||[^\s()|]+)")


class _ConditionParser:
    """Recursive descent over: or > and > not > ( ... ) | quantifier | name."""

    def __init__(self, condition: str, selections: dict[str, Predicate]) -> None:
        self._tokens = _TOKEN_RE.findall(condition)
        self._selections = selections
        self._position = 0

    def parse(self) -> Predicate:
        predicate = self._or()
        if self._position < len(self._tokens):
            token = self._tokens[self._position]
            raise SigmaError("aggregations are not supported" if token == "|" else f"unexpected {token!r} in condition")  # noqa: S105
        return predicate

    def _peek(self) -> str:
        return self._tokens[self._position] if self._position < len(self._tokens) else ""

    def _next(self) -> str:
        token = self._peek()
        if not token:
            raise SigmaError("condition ends unexpectedly")
        self._position += 1
        return token

    def _or(self) -> Predicate:
        terms = [self._and()]
        while self._peek().lower() == "or":
            self._next()
            terms.append(self._and())
        return terms[0] if len(terms) == 1 else lambda event: any(t(event) for t in terms)

    def _and(self) -> Predicate:
        terms = [self._not()]
        while self._peek().lower() == "and":
            self._next()
            terms.append(self._not())
        return terms[0] if len(terms) == 1 else lambda event: all(t(event) for t in terms)

    def _not(self) -> Predicate:
        if self._peek().lower() == "not":
            self._next()
            inner = self._not()
            return lambda event: not inner(event)
        return self._atom()

    def _atom(self) -> Predicate:
        token = self._next()
        if token == "(":  # noqa: S105
            inner = self._or()
            if self._next() != ")":
                raise SigmaError("missing ')' in condition")
            return inner
        if token.lower() in ("1", "any", "all") and self._peek().lower() == "of":
            self._next()
            target = self._next()
            if target == "them":
                names = [n for n in self._selections if not n.startswith("_")]
            else:
                pattern = re.compile(re.escape(target).replace(r"\*", ".*"))
                names = [n for n in self._selections if pattern.fullmatch(n)]
            if not names:
                raise SigmaError(f"no selection matches {target!r}")
            chosen = [self._selections[n] for n in names]
            combine = all if token.lower() == "all" else any
            return lambda event: combine(p(event) for p in chosen)
        if token not in self._selections:
            raise SigmaError(f"unknown selection {token!r} in condition")
        return self._selections[token]


# --- Log sources -----------------------------------------------------------------------------------------

_CATEGORY_EVENT_IDS = {
    "process_creation": {"1", "4688"},
    "network_connection": {"3", "5156"},
    "driver_load": {"6"},
    "image_load": {"7"},
    "create_remote_thread": {"8"},
    "process_access": {"10"},
    "file_event": {"11"},
    "registry_add": {"12"},
    "registry_delete": {"12"},
    "registry_set": {"13"},
    "registry_event": {"12", "13", "14"},
    "create_stream_hash": {"15"},
    "pipe_created": {"17", "18"},
    "wmi_event": {"19", "20", "21"},
    "dns_query": {"22"},
    "ps_script": {"4104"},
    "ps_module": {"4103"},
}
_SERVICE_CHANNELS = {
    "security": "security",
    "system": "system",
    "application": "application",
    "sysmon": "sysmon",
    "powershell": "powershell/operational",
    "powershell-classic": "windows powershell",
    "windefend": "windows defender",
    "taskscheduler": "taskscheduler",
}


def _source_applies(logsource: dict[str, Any], event: _Event) -> bool:
    """Reject events that are known to come from somewhere else."""
    product = str(logsource.get("product") or "").lower()
    if product and event.platform and product != event.platform:
        return False
    if product == "windows":
        event_ids = event.values("EventID")
        expected = _CATEGORY_EVENT_IDS.get(str(logsource.get("category") or ""))
        if expected and event_ids and str(event_ids[0]) not in expected:
            return False
        channel = _SERVICE_CHANNELS.get(str(logsource.get("service") or ""))
        actual = event.values("Channel")
        if channel and actual and channel not in str(actual[0]).lower():
            return False
    return True


# --- Rules --------------------------------------------------------------------------------------------------


@dataclass
class SigmaRule:
    title: str
    rule_id: str
    level: str
    description: str
    techniques: list[str]
    falsepositives: list[str]
    logsource: dict[str, Any]
    path: str
    _predicate: Predicate = field(repr=False)

    def matches(self, alert: dict[str, Any] | _Event) -> bool:
        event = alert if isinstance(alert, _Event) else _Event(alert)
        return _source_applies(self.logsource, event) and self._predicate(event)

    def summary(self) -> dict[str, Any]:
        return {"id": self.rule_id, "title": self.title, "level": self.level, "techniques": self.techniques}


def parse_rule(data: Any, path: str = "<memory>") -> SigmaRule:
    if not isinstance(data, dict):
        raise SigmaError("a rule must be a YAML mapping")
    if "correlation" in data:
        raise SigmaError("correlation rules are not supported")
    detection = data.get("detection")
    if not data.get("title") or not isinstance(detection, dict):
        raise SigmaError("a rule needs a title and a detection section")
    if "timeframe" in detection:
        raise SigmaError("timeframe is not supported")
    conditions = _as_list(detection.get("condition"))
    if not all(isinstance(c, str) and c.strip() for c in conditions):
        raise SigmaError("a rule needs a condition")
    selections = {name: _selection(body) for name, body in detection.items() if name != "condition"}
    predicates = [_ConditionParser(c, selections).parse() for c in conditions]

    level = str(data.get("level") or "medium").lower()
    if level not in LEVELS:
        raise SigmaError(f"unknown level {level!r}")
    tags = [str(tag).lower() for tag in data.get("tags") or []]
    return SigmaRule(
        title=str(data["title"]),
        rule_id=str(data.get("id") or data["title"]),
        level=level,
        description=str(data.get("description") or "").strip(),
        techniques=[tag[7:].upper() for tag in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", tag)],
        falsepositives=[str(fp) for fp in _as_list(data.get("falsepositives") or [])],
        logsource=data.get("logsource") or {},
        path=path,
        _predicate=lambda event: any(p(event) for p in predicates),
    )


# Products and categories whose events the parser can produce. Rules for others
# load, but nothing they look for can arrive under the names they use.
_COVERED_PRODUCTS = {"windows", "linux", "aws"}
_COVERED_CATEGORIES = {*_CATEGORY_EVENT_IDS, "webserver", "antivirus", "firewall", ""}


def coverage_gap(rule: SigmaRule) -> str | None:
    """Why a usable rule will probably never match, or None."""
    product = str(rule.logsource.get("product") or "").lower()
    category = str(rule.logsource.get("category") or "").lower()
    if product and product not in _COVERED_PRODUCTS:
        return f"no field mapping for product {product}"
    if category not in _COVERED_CATEGORIES and product != "linux":
        return f"no field mapping for category {category}"
    return None


@dataclass
class RuleSet:
    rules: list[SigmaRule] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)
    _by_source: dict[tuple[Any, ...], list[SigmaRule]] = field(default_factory=dict, repr=False)

    def _candidates(self, event: _Event) -> list[SigmaRule]:
        """Rules whose log source fits; remembered, as few kinds of source occur."""
        event_id, channel = event.values("EventID"), event.values("Channel")
        key = (len(self.rules), event.platform, str(event_id[:1]), str(channel[:1]))
        candidates = self._by_source.get(key)
        if candidates is None:
            if len(self._by_source) > 5_000:
                self._by_source.clear()
            candidates = [rule for rule in self.rules if _source_applies(rule.logsource, event)]
            self._by_source[key] = candidates
        return candidates

    def compatibility(self) -> dict[str, Any]:
        """Which rules work, which load without covered events, and which are rejected."""
        gaps = [(rule, gap) for rule in self.rules if (gap := coverage_gap(rule))]
        reasons = Counter(re.sub(r"'[^']*'|\".*?\"", "...", reason) for _, reason in self.errors)
        return {
            "total": len(self.rules) + len(self.errors),
            "supported": len(self.rules) - len(gaps),
            "no_matching_log_source": [{"path": r.path, "title": r.title, "reason": gap} for r, gap in gaps],
            "rejected": [{"path": path, "reason": reason} for path, reason in self.errors],
            "rejected_by_reason": dict(reasons.most_common()),
        }

    def add_text(self, text: str, path: str) -> None:
        try:
            documents = [doc for doc in yaml.safe_load_all(text) if doc is not None]
        except yaml.YAMLError as exc:
            self.errors.append((path, f"invalid YAML: {' '.join(str(exc).split())}"))
            return
        for document in documents:
            try:
                self.rules.append(parse_rule(document, path))
            except SigmaError as exc:
                self.errors.append((path, str(exc)))

    def evaluate(self, alert: dict[str, Any]) -> list[SigmaRule]:
        """Matching rules, most severe first."""
        event = _Event(alert)
        hits = [rule for rule in self._candidates(event) if rule._predicate(event)]
        return sorted(hits, key=lambda rule: -LEVELS.index(rule.level))


def load_rules(paths: Iterable[str | Path] = (), include_builtin: bool = True) -> RuleSet:
    """Load the bundled rules plus any files or directories (searched recursively)."""
    ruleset = RuleSet()
    if include_builtin:
        for entry in sorted(resources.files(__package__).joinpath("rules").iterdir(), key=lambda e: e.name):
            if entry.name.endswith(".yml"):
                ruleset.add_text(entry.read_text(encoding="utf-8"), f"builtin/{entry.name}")
    for path in map(Path, paths):
        if not path.exists():
            raise FileNotFoundError(path)
        files = sorted(p for p in path.rglob("*") if p.suffix in (".yml", ".yaml")) if path.is_dir() else [path]
        for file in files:
            try:
                ruleset.add_text(file.read_text(encoding="utf-8"), str(file))
            except (OSError, UnicodeDecodeError) as exc:
                ruleset.errors.append((str(file), f"unreadable: {type(exc).__name__}"))
    if ruleset.errors:
        logger.info("%d Sigma rule(s) could not be loaded", len(ruleset.errors))
    return ruleset


# Formats that record activity rather than detections: their own severity says
# how unusual the event type is, not how bad this event is.
_TELEMETRY_FORMATS = {"windows", "sysmon", "syslog", "cloudtrail", "text"}
_LEVEL_SEVERITY = {"informational": 1, "low": 3, "medium": 5, "high": 7, "critical": 9}


def apply_rules(alert: dict[str, Any], ruleset: RuleSet) -> dict[str, Any]:
    """Return a copy of the alert with ``sigma`` hits."""
    hits = ruleset.evaluate(alert)
    if not hits:
        return {**alert, "sigma": []}
    alert = {**alert, "sigma": [rule.summary() for rule in hits]}
    top = hits[0]
    if alert.get("format") in _TELEMETRY_FORMATS:
        # "Process created" is not what happened here; the rule knows what did.
        alert["original_signature"] = alert["signature"]
        alert["signature"] = top.title
        alert["severity"] = max(alert["severity"], _LEVEL_SEVERITY[top.level])
    return alert
