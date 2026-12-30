"""Turn raw security logs into one alert schema, whatever the source format.

Containers: JSON (object, array, concatenated or NDJSON, common API envelopes),
CSV with a header row, CEF, LEEF and syslog (RFC 3164 and 5424), mixed freely
line by line.

Vendor shapes with dedicated mapping: Windows Event Log / Sysmon, Elastic ECS,
Wazuh, Suricata EVE, AWS CloudTrail, GuardDuty, Microsoft Sentinel / Defender.
Any other JSON is read through a list of common field names.

Nothing is dropped silently: a value that cannot be used (a hostname in an IP
field, an unknown severity) is moved or defaulted and noted in the alert's
``warnings``; a line that cannot be parsed at all is counted in
``ParseResult.skipped``.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from .iocs import extract_iocs, is_ip
from .logging_setup import get_logger
from .timeutil import normalize_timestamp, parse_timestamp

logger = get_logger(__name__)

DEFAULT_SEVERITY = 5
MAX_TEXT_FOR_IOCS = 20_000

# --- Severity ------------------------------------------------------------------

_SEVERITY_WORDS = {
    "informational": 1, "information": 1, "info": 1, "notice": 2, "debug": 0, "none": 0,
    "low": 3, "minor": 3, "warning": 4, "warn": 4, "medium": 5, "moderate": 5, "unknown": 5,
    "error": 6, "major": 7, "high": 8, "alert": 9, "critical": 10, "crit": 10, "severe": 10,
    "emergency": 10, "fatal": 10, "very-high": 10, "very high": 10,
}  # fmt: skip


def _normalize_severity(value: Any) -> int:
    """Map words, 0-10 and 0-100 scales onto 0-10."""
    severity = _severity_or_none(value)
    return DEFAULT_SEVERITY if severity is None else severity


def _severity_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip().lower()
        if text in _SEVERITY_WORDS:
            return _SEVERITY_WORDS[text]
        try:
            value = float(text)
        except ValueError:
            return None
    if not isinstance(value, (int, float)) or value != value:
        return None
    if value > 10:
        value = value / 10 if value <= 100 else 10
    return max(0, min(10, round(value)))


# --- Helpers ----------------------------------------------------------------------


def flatten(data: dict[str, Any], prefix: str = "", depth: int = 0) -> dict[str, Any]:
    """Flatten nested objects into dotted keys; lists stay as values."""
    flat: dict[str, Any] = {}
    for key, value in data.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict) and depth < 8:
            flat.update(flatten(value, f"{name}.", depth + 1))
        else:
            flat[name] = value
    return flat


class _Fields:
    """Case-insensitive lookup over a flattened event."""

    def __init__(self, event: dict[str, Any]) -> None:
        self._data = {key.lower(): value for key, value in event.items()}

    def get(self, *names: str) -> Any:
        for name in names:
            value = self._data.get(name.lower())
            if isinstance(value, list) and value and not isinstance(value[0], (dict, list)):
                value = value[0]
            if value not in (None, "", "-", [], {}):
                return value
        return None

    def text(self, *names: str) -> str | None:
        value = self.get(*names)
        return None if value is None or isinstance(value, (dict, list)) else str(value).strip() or None

    def __contains__(self, name: str) -> bool:
        return self.get(name) is not None


def _values_text(value: Any) -> str:
    """All values of an event, without keys: "event.id" is a key, not a domain."""
    if isinstance(value, dict):
        return "\n".join(_values_text(v) for v in value.values())
    if isinstance(value, list):
        return "\n".join(_values_text(v) for v in value)
    return "" if value is None else str(value)


def _split_address(value: str) -> tuple[str | None, str | None]:
    """Classify an address field as (ip, hostname), accepting ip:port and [ipv6]:port."""
    value = value.strip()
    if is_ip(value):
        return value, None
    bracketed = re.match(r"^\[([^\]]+)\](?::\d+)?$", value)
    if bracketed and is_ip(bracketed.group(1)):
        return bracketed.group(1), None
    host, _, port = value.rpartition(":")
    if port.isdigit() and is_ip(host):
        return host, None
    if re.fullmatch(r"[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?", value) and not re.fullmatch(r"[\d.]+", value):
        return None, value
    return None, None


# Everything but tab and newline: escape sequences in a log can rewrite the
# analyst's terminal. The untouched original stays in ``raw``.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def _build(
    *,
    fmt: str,
    raw: str,
    event: dict[str, Any],
    signature: Any = None,
    message: Any = None,
    severity: Any = None,
    timestamp: Any = None,
    source: Any = None,
    src: Any = None,
    dest: Any = None,
    host: Any = None,
    user: Any = None,
    process: Any = None,
    command_line: Any = None,
    event_id: Any = None,
    alert_id: Any = None,
    platform: str | None = None,
    techniques: list[str] | None = None,
) -> dict[str, Any]:
    warnings: list[str] = []

    addresses: dict[str, str | None] = {"src_ip": None, "src_host": None, "dest_ip": None, "dest_host": None}
    for side, value in (("src", src), ("dest", dest)):
        if value is None:
            continue
        ip, name = _split_address(str(value))
        addresses[f"{side}_ip"], addresses[f"{side}_host"] = ip, name
        if ip is None and name is None:
            warnings.append(f"{side} address {str(value)[:80]!r} is neither an IP nor a hostname")

    normalized_severity = _severity_or_none(severity)
    if normalized_severity is None:
        normalized_severity = DEFAULT_SEVERITY
        if severity is not None:
            warnings.append(f"unknown severity {str(severity)[:40]!r}, using {DEFAULT_SEVERITY}")

    iso = normalize_timestamp(timestamp)
    if iso is None and timestamp not in (None, ""):
        warnings.append(f"unparseable timestamp {str(timestamp)[:60]!r}")

    message = _CONTROL_RE.sub(" ", str(message or "")).strip()
    signature = _CONTROL_RE.sub(" ", str(signature or ""))
    signature = re.sub(r"\s+", " ", signature).strip()
    if not signature:
        signature = message.splitlines()[0][:120] if message else "unspecified"

    text = _values_text(event) if event else raw
    return {
        "id": str(alert_id) if alert_id not in (None, "") else "",
        "timestamp": iso,
        "source": str(source or "unknown"),
        "signature": signature,
        "severity": normalized_severity,
        "message": message,
        **addresses,
        "host": str(host) if host else None,
        "user": str(user) if user else None,
        "process": str(process) if process else None,
        "command_line": str(command_line) if command_line else None,
        "event_id": str(event_id) if event_id is not None else None,
        "format": fmt,
        "platform": platform,
        "iocs": extract_iocs(text[:MAX_TEXT_FOR_IOCS]),
        "technique_hints": techniques or [],
        "warnings": warnings,
        "raw": raw,
        "event": event,
    }


# --- Windows Event Log and Sysmon ------------------------------------------------------

# Event ID -> (title, severity when the event does not say more)
WINDOWS_SECURITY_EVENTS: dict[int, tuple[str, int]] = {
    1102: ("Security audit log cleared", 8),
    4624: ("Successful logon", 1),
    4625: ("Failed logon", 3),
    4648: ("Logon with explicit credentials", 3),
    4663: ("Object access attempt", 2),
    4672: ("Special privileges assigned to new logon", 2),
    4688: ("Process created", 1),
    4697: ("Service installed", 6),
    4698: ("Scheduled task created", 5),
    4702: ("Scheduled task updated", 4),
    4719: ("System audit policy changed", 7),
    4720: ("User account created", 5),
    4723: ("Password change attempt", 2),
    4724: ("Password reset attempt", 4),
    4726: ("User account deleted", 4),
    4728: ("Member added to global security group", 6),
    4732: ("Member added to local security group", 6),
    4738: ("User account changed", 3),
    4740: ("User account locked out", 5),
    4756: ("Member added to universal security group", 6),
    4768: ("Kerberos TGT requested", 1),
    4769: ("Kerberos service ticket requested", 1),
    4771: ("Kerberos pre-authentication failed", 3),
    4776: ("NTLM credential validation", 2),
    5140: ("Network share accessed", 2),
    5145: ("Network share object checked", 2),
    7045: ("New service installed", 6),
}
SYSMON_EVENTS: dict[int, tuple[str, int]] = {
    1: ("Process created", 1),
    2: ("File creation time changed", 4),
    3: ("Network connection", 1),
    6: ("Driver loaded", 3),
    7: ("Image loaded", 1),
    8: ("Remote thread created", 6),
    10: ("Process access", 3),
    11: ("File created", 1),
    12: ("Registry object created or deleted", 2),
    13: ("Registry value set", 2),
    15: ("Alternate data stream created", 4),
    17: ("Named pipe created", 2),
    19: ("WMI filter registered", 6),
    20: ("WMI consumer registered", 6),
    21: ("WMI consumer bound to filter", 7),
    22: ("DNS query", 1),
    25: ("Process tampering", 8),
}
_WINDOWS_MARKERS = (
    "channel", "winlog.channel", "system.channel", "computer", "system.computer", "event.system.computer",
    "winlog.computer_name", "providername", "provider_name", "provider", "sourcename", "logname",
    "targetusername", "subjectusername", "event.system.channel", "machinename",
)  # fmt: skip


def _flat_windows(raw: dict[str, Any]) -> dict[str, Any]:
    """Flatten the Windows event layouts so EventData fields sit at the top level."""
    flat = flatten(raw)
    result = dict(flat)
    for key, value in flat.items():
        # winlog.event_data.X, Event.EventData.X, EventData.X, System.X ...
        short = re.sub(
            r"^(?:_source\.)?(?:winlog\.|data\.win\.|event\.)?(?:event_?data|system|userdata)\.", "", key, flags=re.I
        )
        if short != key:
            short = short[0].upper() + short[1:]
            result.setdefault(short, value)
        if isinstance(value, list) and key.lower().endswith("eventdata.data"):
            for item in value:  # [{"@Name": "Image", "#text": "..."}]
                if isinstance(item, dict):
                    name = item.get("@Name") or item.get("Name")
                    text = item.get("#text", item.get("text", item.get("Value")))
                    if name:
                        result.setdefault(str(name), text)
    return result


# Labels in the rendered English text of an event -> EventData field.
_MESSAGE_FIELDS = {
    "process command line": "CommandLine",
    "new process name": "NewProcessName",
    "creator process name": "ParentProcessName",
    "source network address": "IpAddress",
    "client address": "IpAddress",
    "logon type": "LogonType",
    "service name": "ServiceName",
    "service file name": "ServiceFileName",
    "ticket encryption type": "TicketEncryptionType",
    "task name": "TaskName",
    "group name": "TargetUserName",
}


def _fields_from_message(message: str, is_sysmon: bool) -> dict[str, str]:
    """Recover EventData from the text that Get-WinEvent shows, when the data itself was not exported."""
    found: dict[str, str] = {}
    accounts: list[str] = []
    for line in message[:MAX_TEXT_FOR_IOCS].splitlines():
        label, separator, value = line.strip().partition(":")
        value = value.strip()
        if not separator or value in ("", "-"):
            continue
        if is_sysmon:  # already "CommandLine: ...", with the field's real name
            if label.isalnum():
                found.setdefault(label, value)
        elif label.lower() == "account name":
            accounts.append(value)
        elif label.lower() in _MESSAGE_FIELDS:
            found.setdefault(_MESSAGE_FIELDS[label.lower()], value)
    if accounts:
        found["SubjectUserName"] = accounts[0]
        found.setdefault("TargetUserName", accounts[-1])
    return found


def _windows_event_id(flat: _Fields) -> int | None:
    value = flat.text(
        "EventID", "Event_ID", "EventId", "event_id", "winlog.event_id", "Event.System.EventID",
        "Event.System.EventID.#text", "System.EventID", "event.code", "data.win.system.eventID", "Id",
    )  # fmt: skip
    return int(value) if value and value.isdigit() else None


def _parse_windows(raw: dict[str, Any], raw_text: str) -> dict[str, Any] | None:
    event = _flat_windows(raw)
    f = _Fields(event)
    event_id = _windows_event_id(f)
    if event_id is None or not any(marker in f for marker in _WINDOWS_MARKERS):
        return None

    channel = f.text("Channel", "winlog.channel", "LogName") or ""
    provider = f.text("ProviderName", "Provider_Name", "winlog.provider_name", "Provider.Name", "SourceName") or ""
    is_sysmon = "sysmon" in f"{channel} {provider}".lower()
    text = f.text("Message", "message", "RenderedDescription")
    if text and "\n" in text:
        event = {**_fields_from_message(text, is_sysmon), **event}
        f = _Fields(event)
    catalog = SYSMON_EVENTS if is_sysmon else WINDOWS_SECURITY_EVENTS
    label = "Sysmon" if is_sysmon else "Windows"
    title, severity = catalog.get(event_id, (f"{channel or 'event'}", 2))

    event.setdefault("EventID", event_id)
    if channel:
        event.setdefault("Channel", channel)
    user = f.text("TargetUserName", "User", "SubjectUserName", "user.name", "UserName")
    if event_id in (4688, 4697, 4698, 4720, 4726, 4728, 4732, 4738, 4756):  # the actor, not the target
        user = f.text("SubjectUserName", "User", "user.name") or user
    process = f.text("Image", "NewProcessName", "ProcessName", "process.executable", "ServiceFileName", "ImagePath")
    command_line = f.text("CommandLine", "ProcessCommandLine", "process.command_line", "ScriptBlockText")

    # Sysmon 3 and 22 describe traffic; elsewhere the address is the logon source.
    src = f.text("IpAddress", "SourceIp", "source.ip", "SourceAddress", "ClientAddress")
    if src and src.lower().startswith("::ffff:"):
        src = src[7:]
    if src in ("::1", "127.0.0.1"):
        src = None
    message = text or title
    if command_line:
        message = f"{title}: {command_line}"
    return _build(
        fmt="sysmon" if is_sysmon else "windows",
        raw=raw_text,
        event=event,
        signature=f"{label} {event_id}: {title}",
        message=message,
        severity=severity,
        timestamp=f.get(
            "UtcTime", "TimeCreated", "@timestamp", "EventTime", "TimeGenerated", "SystemTime",
            "TimeCreated.SystemTime", "TimeCreated.@SystemTime", "TimeCreated.value", "timestamp", "_time",
        ),
        source=provider or channel or "Windows",
        src=src,
        dest=f.text("DestinationIp", "destination.ip", "DestAddress"),
        host=f.text("Computer", "winlog.computer_name", "host.name", "hostname", "MachineName"),
        user=user,
        process=process,
        command_line=command_line,
        event_id=event_id,
        alert_id=f.text("RecordID", "_id"),
        platform="windows",
    )


# --- Other JSON vendors ---------------------------------------------------------------------


def _parse_wazuh(raw: dict[str, Any], raw_text: str) -> dict[str, Any] | None:
    rule = raw.get("rule")
    if not isinstance(rule, dict) or "level" not in rule or "description" not in rule:
        return None
    event = _flat_windows(raw)
    f = _Fields(event)
    mitre = rule.get("mitre")
    techniques = mitre.get("id") if isinstance(mitre, dict) else None
    level = str(rule["level"])
    is_windows = "data.win.system.eventid" in f
    return _build(
        fmt="wazuh",
        raw=raw_text,
        event=event,
        signature=rule["description"],
        message=f.text("full_log", "data.win.system.message") or rule["description"],
        severity=min(10, round(int(level) * 10 / 15)) if level.isdigit() else None,
        timestamp=f.get("timestamp", "@timestamp"),
        source="Wazuh",
        src=f.text("data.srcip", "data.src_ip", "data.win.eventdata.ipAddress"),
        dest=f.text("data.dstip", "data.dest_ip"),
        host=f.text("agent.name", "predecoder.hostname"),
        user=f.text("data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName"),
        process=f.text("data.win.eventdata.image", "predecoder.program_name"),
        command_line=f.text("data.win.eventdata.commandLine", "data.command"),
        event_id=f.text("data.win.system.eventID"),
        alert_id=f.text("id"),
        platform="windows" if is_windows else None,
        techniques=[str(t) for t in techniques] if isinstance(techniques, list) else None,
    )


def _parse_suricata(raw: dict[str, Any], raw_text: str) -> dict[str, Any] | None:
    alert = raw.get("alert")
    if not isinstance(alert, dict) or "signature" not in alert or "signature_id" not in alert:
        return None
    event = flatten(raw)
    f = _Fields(event)
    # Suricata priorities run the other way: 1 is the most severe.
    severity = {1: 8, 2: 5, 3: 3, 4: 1}.get(alert.get("severity", 3), DEFAULT_SEVERITY)
    context = [f.text("http.hostname"), f.text("dns.rrname", "dns.query.rrname"), f.text("tls.sni")]
    return _build(
        fmt="suricata",
        raw=raw_text,
        event=event,
        signature=alert["signature"],
        message=" ".join([str(alert.get("category") or alert["signature"]), *(c for c in context if c)]),
        severity=severity,
        timestamp=f.get("timestamp"),
        source="Suricata",
        src=f.text("src_ip"),
        dest=f.text("dest_ip"),
        event_id=alert["signature_id"],
        techniques=[str(t) for t in (alert.get("metadata") or {}).get("mitre_technique_id", [])],
    )


def _parse_cloudtrail(raw: dict[str, Any], raw_text: str) -> dict[str, Any] | None:
    if "eventName" not in raw or "eventSource" not in raw:
        return None
    event = flatten(raw)
    f = _Fields(event)
    error = f.text("errorCode")
    name = raw["eventName"]
    failed_login = name == "ConsoleLogin" and f.text("responseElements.ConsoleLogin") == "Failure"
    signature = f"AWS {name}" + (" failed" if failed_login else f" ({error})" if error else "")
    return _build(
        fmt="cloudtrail",
        raw=raw_text,
        event=event,
        signature=signature,
        message=f.text("errorMessage") or f"{raw['eventSource']} {name}",
        severity=4 if error or failed_login else 1,
        timestamp=raw.get("eventTime"),
        source="AWS CloudTrail",
        src=f.text("sourceIPAddress"),
        user=f.text("userIdentity.userName", "userIdentity.arn", "userIdentity.type"),
        host=f.text("recipientAccountId"),
        event_id=name,
        alert_id=f.text("eventID"),
        platform="aws",
    )


def _parse_guardduty(raw: dict[str, Any], raw_text: str) -> dict[str, Any] | None:
    detail = raw.get("detail")  # EventBridge wraps the finding
    finding: dict[str, Any] = detail if isinstance(detail, dict) else raw
    lowered = {str(k).lower(): v for k, v in finding.items()}
    if not {"type", "severity", "resource", "service"} <= lowered.keys():
        return None
    event = flatten(finding)
    f = _Fields(event)
    action = "service.action.networkConnectionAction.remoteIpDetails.ipAddressV4"
    return _build(
        fmt="guardduty",
        raw=raw_text,
        event=event,
        signature=lowered["type"],
        message=lowered.get("description") or lowered.get("title"),
        severity=lowered["severity"],
        timestamp=f.get("updatedAt", "createdAt", "service.eventLastSeen"),
        source="AWS GuardDuty",
        src=f.text(action, "service.action.awsApiCallAction.remoteIpDetails.ipAddressV4"),
        host=f.text("resource.instanceDetails.instanceId"),
        user=f.text("resource.accessKeyDetails.userName"),
        alert_id=lowered.get("id"),
        platform="aws",
    )


_LINUX_HINT_RE = re.compile(r"\b(sshd|sudo|auditd|systemd|cron|pam_unix|linux)\b", re.I)


def _parse_generic(raw: dict[str, Any], raw_text: str) -> dict[str, Any]:
    event = flatten(raw)
    f = _Fields(event)
    message = f.text(
        "message", "msg", "description", "Description", "kibana.alert.reason", "event.original", "summary", "details",
        "name", "title", "properties.description",
    )  # fmt: skip
    signature = f.text(
        "signature", "rule.name", "rule_name", "kibana.alert.rule.name", "signal.rule.name", "AlertName",
        "AlertDisplayName", "alertDisplayName", "properties.alertDisplayName", "rule", "alert_name", "title", "sig",
        "alert", "threat.name", "event.action", "name", "category", "event_type", "type",
    )  # fmt: skip
    src = f.text(
        "src_ip", "source_ip", "source.ip", "srcip", "src", "sourceAddress", "source_address", "client.ip",
        "client_ip", "clientip", "remote_ip", "RemoteIP", "IPAddress", "id.orig_h", "saddr", "sourceIPAddress",
    )  # fmt: skip
    dest = f.text(
        "dest_ip", "destination_ip", "destination.ip", "dst_ip", "dstip", "dst", "dest", "destinationAddress",
        "destination_address", "server.ip", "target_ip", "id.resp_h", "daddr",
    )  # fmt: skip
    host = f.text(
        "host", "hostname", "host.name", "computer", "computer_name", "device_name", "DeviceName", "CompromisedEntity",
        "agent.name", "endpoint", "asset", "dvc", "machine",
    )  # fmt: skip
    if src is None and dest is None and message:
        found = extract_iocs(message)["ips"]
        src, dest = [*found, None, None][:2]
    os_name = (f.text("os", "host.os.type", "host.os.family", "platform", "os.type") or "").lower()
    platform = next((p for p in ("windows", "linux", "macos") if p in os_name), None)
    hints = f.get("technique_id", "mitre_technique", "threat.technique.id", "kibana.alert.rule.threat.technique.id")
    return _build(
        fmt="json",
        raw=raw_text,
        event=event,
        signature=signature,
        message=message,
        severity=f.get(
            "severity", "sev", "priority", "level", "log.level", "kibana.alert.severity", "event.severity",
            "AlertSeverity", "Severity", "properties.severity", "risk_score", "event.risk_score", "urgency",
        ),
        timestamp=f.get(
            "timestamp", "time", "@timestamp", "eventTime", "event_time", "_time", "ts", "datetime", "date",
            "TimeGenerated", "StartTime", "created_at", "createdDateTime", "properties.timeGenerated",
        ),
        source=f.text(
            "source", "product", "vendor", "sensor", "event.module", "ProductName", "ProviderName", "observer.product"
        ),
        src=src,
        dest=dest,
        host=host,
        user=f.text("user", "username", "user.name", "user_name", "account", "src_user", "dest_user", "AccountName"),
        process=f.text("process", "process.name", "process_name", "process.executable", "Image", "FileName"),
        command_line=f.text("command_line", "commandline", "process.command_line", "ProcessCommandLine", "cmdline"),
        event_id=f.text("event_id", "event.code"),
        alert_id=f.text("id", "alert_id", "uuid", "_id", "event.id", "SystemAlertId", "kibana.alert.uuid"),
        platform=platform,
        techniques=[str(hints)] if hints else None,
    )


_JSON_PARSERS = (_parse_wazuh, _parse_suricata, _parse_cloudtrail, _parse_guardduty, _parse_windows)


def parse_json_alert(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize one JSON-shaped event, picking the vendor mapping by its shape."""
    raw_text = json.dumps(raw, ensure_ascii=False, default=str)
    if isinstance(raw.get("_source"), dict):  # Elasticsearch hit
        raw = {**raw["_source"], "_id": raw.get("_id")}
    elif isinstance(raw.get("result"), dict) and len(raw) <= 4:  # Splunk export
        raw = raw["result"]
    if isinstance(raw.get("_raw"), str) and raw["_raw"].lstrip().startswith("{"):
        try:
            inner = json.loads(raw["_raw"])
            if isinstance(inner, dict):
                raw = {**raw, **inner}
        except json.JSONDecodeError:
            pass
    for parse in _JSON_PARSERS:
        alert = parse(raw, raw_text)
        if alert is not None:
            return alert
    return _parse_generic(raw, raw_text)


# --- CEF and LEEF ------------------------------------------------------------------------------

# A key is a word followed by '=', at the start or after whitespace. The CEF
# spec requires '=' inside values to be escaped, so "a \= b" is not a key.
_CEF_KEY_RE = re.compile(r"(?:^|(?<=\s))([A-Za-z][\w.\[\]]*)=")
_CEF_ESCAPE_MAP = {"n": "\n", "r": "\r", "\\": "\\", "=": "=", "|": "|"}


def _unescape_cef_value(value: str) -> str:
    return re.sub(r"\\(.)", lambda m: _CEF_ESCAPE_MAP.get(m.group(1), "\\" + m.group(1)), value)


def parse_cef_extension(extension: str) -> dict[str, str]:
    """Parse "key1=val1 key2=val with spaces" honouring CEF escapes."""
    matches = list(_CEF_KEY_RE.finditer(extension))
    result: dict[str, str] = {}
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(extension)
        result[match.group(1)] = _unescape_cef_value(extension[match.end() : end].rstrip())
    if not matches and extension.strip():
        logger.warning("CEF extension had no parseable key=value pairs: %r", extension[:120])
    return result


def _syslog_host(prefix: str) -> str | None:
    """Host of the syslog header in front of a CEF/LEEF payload, if there is one."""
    match = _RFC5424_RE.match(prefix + " - - -") or _RFC3164_RE.match(prefix + " x: x")
    return match.group("host") if match else None


def parse_cef(line: str) -> dict[str, Any]:
    """Parse one CEF line, with or without a syslog header in front."""
    start = line.find("CEF:")
    parts = re.split(r"(?<!\\)\|", line[start:], maxsplit=7) if start >= 0 else []
    if len(parts) < 7:
        raise ValueError("Not a valid CEF line")
    vendor, product, _, sig_id, name, severity = (_unescape_cef_value(p) for p in parts[1:7])
    ext = parse_cef_extension(parts[7] if len(parts) > 7 else "")
    message = ext.get("msg") or name
    src, dest = ext.get("src") or ext.get("shost"), ext.get("dst") or ext.get("dhost")
    if not src and not dest:
        src, dest = (extract_iocs(message)["ips"] + [None, None])[:2]
    return _build(
        fmt="cef",
        raw=line,
        event={**ext, "vendor": vendor, "product": product, "signature_id": sig_id, "name": name},
        signature=f"{sig_id}:{name}",
        message=message,
        severity=severity,
        timestamp=ext.get("rt") or ext.get("end") or ext.get("start"),
        source=f"{vendor}/{product}",
        src=src,
        dest=dest,
        host=ext.get("dvchost") or ext.get("dvc") or _syslog_host(line[:start].strip()),
        user=ext.get("suser") or ext.get("duser"),
        process=ext.get("sproc") or ext.get("dproc"),
        event_id=sig_id,
        alert_id=ext.get("externalId"),
    )


def parse_leef(line: str) -> dict[str, Any]:
    """Parse one LEEF 1.0/2.0 line (IBM QRadar)."""
    start = line.find("LEEF:")
    version = line[start + 5 : start + 6]
    parts = line[start:].split("|", 6 if version == "2" else 5) if start >= 0 else []
    if len(parts) < (7 if version == "2" else 6):
        raise ValueError("Not a valid LEEF line")
    vendor, product, _, event_id = parts[1:5]
    delimiter = "\t"
    if version == "2" and parts[5]:
        code = re.fullmatch(r"(?:0?x)([0-9a-fA-F]{1,4})", parts[5])
        delimiter = chr(int(code.group(1), 16)) if code else parts[5][0]
    attributes = dict(item.split("=", 1) for item in parts[-1].split(delimiter) if "=" in item)
    attributes = {key.strip(): value.strip() for key, value in attributes.items()}
    return _build(
        fmt="leef",
        raw=line,
        event={**attributes, "vendor": vendor, "product": product, "EventID": event_id},
        signature=event_id,
        message=attributes.get("msg") or attributes.get("cat") or event_id,
        severity=attributes.get("sev"),
        timestamp=attributes.get("devTime"),
        source=f"{vendor}/{product}",
        src=attributes.get("src"),
        dest=attributes.get("dst"),
        host=attributes.get("identHostName") or _syslog_host(line[:start].strip()),
        user=attributes.get("usrName"),
        event_id=event_id,
    )


# --- Syslog ------------------------------------------------------------------------------------------

_RFC3164_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}(?:\s+\d{4})?\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*)"
    r"\s+(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$",
    re.DOTALL,
)
_RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>\d{1,2}\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<proc>\S+)\s+(?P<pid>\S+)\s+(?P<msgid>\S+)\s*"
    r"(?:-|(?P<sd>(?:\[.*?(?<!\\)\])+))?\s*(?P<msg>.*)$",
    re.DOTALL,
)
# RFC 5424 severity 0 (emergency) .. 7 (debug)
_SYSLOG_PRIORITY = (10, 10, 9, 6, 4, 2, 1, 0)

# Well-known daemon messages, so that syslog lines get meaningful signatures.
_SYSLOG_RULES: list[tuple[re.Pattern[str], str, int]] = [
    (re.compile(r"Failed (?:password|publickey)|authentication failure|Invalid user", re.I), "Failed login", 4),
    (re.compile(r"Accepted (?:password|publickey|keyboard-interactive)", re.I), "Successful login", 1),
    (re.compile(r"POSSIBLE BREAK-IN ATTEMPT|maximum authentication attempts", re.I), "SSH brute force suspected", 6),
    (re.compile(r"NOT in sudoers|incorrect password attempts?", re.I), "Sudo violation", 6),
    (re.compile(r"new user: name=|useradd.*new user", re.I), "User account created", 5),
    (re.compile(r"\badd '?\S+'? to (?:shadow )?group '?(?:sudo|wheel|root|admin)", re.I), "User added to admin group", 7),
    (re.compile(r"segfault at|Out of memory: Kill", re.I), "Process crash", 3),
]
_SYSLOG_USER_RE = re.compile(
    r"(?:for(?: invalid user)?|Invalid user|\buser[= ]|name=)\s*'?([A-Za-z_][\w.\\$-]*)", re.I
)


def parse_syslog(line: str) -> dict[str, Any]:
    """Parse one syslog line; anything unrecognized still becomes a usable alert."""
    text = line.strip()
    match = _RFC5424_RE.match(text) or _RFC3164_RE.match(text)
    if not match:
        ips = (extract_iocs(text)["ips"] + [None, None])[:2]
        return _build(fmt="text", raw=line, event={}, message=text, src=ips[0], dest=ips[1])

    parts = match.groupdict()
    message, process = parts["msg"].strip(), parts["proc"]
    severity = _SYSLOG_PRIORITY[int(parts["pri"]) % 8] if parts["pri"] else DEFAULT_SEVERITY
    # The process name alone would make every message of a daemon "the same alert".
    signature = f"{process}: {_message_template(message)}"
    for pattern, title, rule_severity in _SYSLOG_RULES:
        if pattern.search(message):
            signature, severity = f"{process}: {title}", rule_severity
            break
    ips = (extract_iocs(message)["ips"] + [None, None])[:2]
    user = _SYSLOG_USER_RE.search(message)
    host = parts["host"]
    command = re.search(r"COMMAND=(.+)$", message)
    is_unix = bool(_LINUX_HINT_RE.search(process))
    return _build(
        fmt="syslog",
        raw=line,
        event={"host": host, "process": process, "message": message, "pid": parts["pid"]},
        signature=signature,
        message=message,
        severity=severity,
        timestamp=parts["ts"],
        source=host,
        src=ips[0],
        dest=ips[1],
        host=host,
        user=user.group(1) if user else None,
        process=process,
        command_line=command.group(1) if command else None,
        platform="linux" if is_unix else None,
    )


def _message_template(message: str) -> str:
    """Replace the variable parts of a message so repeats share a signature."""
    template = re.sub(r"\b[0-9a-fA-F]{8,}\b|\b\d+(?:\.\d+)*\b", "*", message)
    return template[:100]


# --- Containers -----------------------------------------------------------------------------------------


@dataclass
class ParseResult:
    alerts: list[dict[str, Any]] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    @property
    def formats(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for alert in self.alerts:
            counts[alert["format"]] = counts.get(alert["format"], 0) + 1
        return counts


_ENVELOPE_KEYS = ("alerts", "records", "events", "value", "results", "findings", "data", "items", "logs")


def _unwrap(data: Any) -> Iterator[Any]:
    """Yield events out of arrays and the envelopes that APIs put around them."""
    if isinstance(data, list):
        for item in data:
            yield from _unwrap(item)
        return
    if isinstance(data, dict):
        hits = data.get("hits")
        if isinstance(hits, dict) and isinstance(hits.get("hits"), list):
            yield from hits["hits"]
            return
        # An alert may carry a list of its own; an envelope has no identity.
        is_event = bool({"signature", "rule", "severity", "message", "EventID"} & data.keys())
        for key, value in data.items():
            if is_event or key.lower() not in _ENVELOPE_KEYS or not isinstance(value, list):
                continue
            if value and isinstance(value[0], dict):
                yield from value
                return
    yield data


def _iter_json(text: str) -> Iterator[Any] | None:
    """Decode a JSON document or several concatenated ones; None if it is not JSON."""
    decoder = json.JSONDecoder()
    documents, position = [], 0
    while position < len(text):
        try:
            document, position = decoder.raw_decode(text, position)
        except (json.JSONDecodeError, RecursionError):
            return None
        documents.append(document)
        while position < len(text) and text[position] in " \t\r\n,\x1e":
            position += 1
    return iter(documents)


def _parse_csv(text: str) -> list[dict[str, Any]] | None:
    """Rows of a CSV/TSV file with a header row, or None when it is not one."""
    header = text.split("\n", 1)[0]
    delimiter = max(",;\t", key=header.count)
    try:
        reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
        names = [(name or "").strip().lower() for name in reader.fieldnames or []]
        known = {
            "timestamp", "time", "@timestamp", "_time", "date", "src_ip", "source_ip", "src", "dest_ip", "dst_ip",
            "signature", "rule", "rule_name", "message", "msg", "severity", "eventid", "event_id", "timegenerated",
            "alertname", "description", "computer", "host", "hostname", "user", "username",
        }  # fmt: skip
        if len(names) < 3 or len(known & set(names)) < 2:
            return None
        return [
            {key.strip(): value for key, value in row.items() if key and value not in (None, "")} for row in reader
        ]
    except csv.Error:
        return None


def _parse_line(line: str) -> list[dict[str, Any]]:
    if line.startswith(("{", "[{")):
        documents = _iter_json(line)
        if documents is None:
            raise ValueError("invalid JSON")
        return [parse_json_alert(item) for doc in documents for item in _unwrap(doc) if isinstance(item, dict)]
    if "CEF:" in line:
        return [parse_cef(line)]
    if "LEEF:" in line:
        return [parse_leef(line)]
    return [parse_syslog(line)]


def parse_events(raw_input: str | list[Any] | dict[str, Any]) -> ParseResult:
    """Parse any supported input, detecting the format, and report what was skipped."""
    result = ParseResult()
    items: Iterator[Any] | list[Any] | None

    if isinstance(raw_input, str):
        text = raw_input.lstrip("\ufeff").strip()
        if not text:
            return result
        items = None
        if text[0] in "{[":
            items = _iter_json(text)
        elif not text.startswith("<"):
            items = _parse_csv(text)
        if items is None and re.match(r"^(\[\s*[\[{\"]|\{\s*\n)", text):
            result.skipped.append("input looks like a JSON document but is not valid JSON")
            return _finish(result)
        if items is None:
            for number, line in enumerate(text.splitlines(), 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    result.alerts.extend(_parse_line(line))
                except Exception as exc:  # noqa: BLE001 - see below
                    result.skipped.append(f"line {number}: {exc}")
            return _finish(result)
    else:
        items = [raw_input]

    for number, item in enumerate((event for doc in items for event in _unwrap(doc)), 1):
        if not isinstance(item, dict):
            result.skipped.append(f"item {number}: expected an object, got {type(item).__name__}")
            continue
        try:
            result.alerts.append(parse_json_alert(item))
        except Exception as exc:  # noqa: BLE001 - one hostile event must not hide the others
            result.skipped.append(f"item {number}: {exc}")
    return _finish(result)


def _without_surrogates(value: Any) -> Any:
    """Replace lone surrogates ("\\ud800" in JSON), which no file or socket can encode."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {_without_surrogates(k): _without_surrogates(v) for k, v in value.items()}
    return [_without_surrogates(v) for v in value] if isinstance(value, list) else value


def _finish(result: ParseResult) -> ParseResult:
    """Give every alert a unique id that is stable across runs on the same input."""
    seen: dict[str, int] = {}
    for i, alert in enumerate(result.alerts):
        try:
            alert["raw"].encode("utf-8")
        except UnicodeEncodeError:
            alert = result.alerts[i] = _without_surrogates(alert)
        base = alert["id"] or hashlib.sha256(alert["raw"].encode("utf-8")).hexdigest()[:12]
        count = seen[base] = seen.get(base, 0) + 1
        alert["id"] = base if count == 1 else f"{base}-{count}"
    if result.skipped:
        logger.warning("Skipped %d unparseable event(s); first: %s", len(result.skipped), result.skipped[0])
    logger.info("Parsed %d alert(s)", len(result.alerts))
    return result


def merge_results(results: Iterable[ParseResult]) -> ParseResult:
    """Combine several inputs into one, keeping alert ids unique."""
    merged = ParseResult()
    seen: dict[str, int] = {}
    for result in results:
        for alert in result.alerts:
            count = seen[alert["id"]] = seen.get(alert["id"], 0) + 1
            merged.alerts.append(alert if count == 1 else {**alert, "id": f"{alert['id']}.{count}"})
        merged.skipped.extend(result.skipped)
    return merged


def parse_alerts(raw_input: str | list[Any] | dict[str, Any]) -> list[dict[str, Any]]:
    """Shortcut for parse_events(...).alerts."""
    return parse_events(raw_input).alerts


__all__ = [
    "ParseResult", "flatten", "merge_results", "parse_alerts", "parse_cef", "parse_cef_extension", "parse_events",
    "parse_json_alert", "parse_leef", "parse_syslog", "parse_timestamp",
]  # fmt: skip
