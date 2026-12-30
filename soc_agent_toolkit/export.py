"""Export an analysis for other tools: STIX 2.1, ATT&CK Navigator and CSV."""

from __future__ import annotations

import csv
import io
import json
import uuid
from typing import Any

from .iocs import is_ip
from .mitre import attack_version

# Namespace that STIX 2.1 prescribes for deterministic observable IDs.
_STIX_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
_HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}


def _stix_id(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(_STIX_NAMESPACE, f'soc-agent-toolkit:{kind}:{key}')}"


def _stix_time(value: str) -> str:
    return value if "." in value else value.replace("Z", ".000Z")


def _pattern(ioc: str, kind: str) -> str:
    quoted = ioc.replace("\\", "\\\\").replace("'", "\\'")
    if kind == "ip" and is_ip(ioc):
        return f"[{'ipv6' if ':' in ioc else 'ipv4'}-addr:value = '{quoted}']"
    if kind.startswith("hash:"):
        return f"[file:hashes.'{_HASH_NAMES[kind[5:]]}' = '{quoted}']"
    return f"[domain-name:value = '{quoted}']"


def to_stix(result: dict[str, Any]) -> str:
    """A STIX 2.1 bundle: one report per P1-P3 incident, its techniques and flagged indicators.

    Only indicators with a malicious or suspicious verdict are exported. The
    receiving platform may block on them, so an unchecked address must not be there.
    """
    created = _stix_time(result["generated_at"])
    common = {"spec_version": "2.1", "created": created, "modified": created}
    identity = {
        "type": "identity",
        "id": _stix_id("identity", "self"),
        **common,
        "name": "SOC Agent Toolkit",
        "identity_class": "system",
    }
    objects: dict[str, dict[str, Any]] = {identity["id"]: identity}
    alerts = {alert["id"]: alert for alert in result["alerts"]}

    for incident in result["incidents"]:
        if incident["priority_tier"] == "P4":
            continue
        refs: list[str] = []
        for entry in incident["techniques"]:
            tid = entry["technique_id"]
            pattern_id = _stix_id("attack-pattern", tid)
            refs.append(pattern_id)
            objects[pattern_id] = {
                "type": "attack-pattern",
                "id": pattern_id,
                **common,
                "created_by_ref": identity["id"],
                "name": entry["technique"],
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": tid,
                        "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}",
                    }
                ],
            }
        for alert_id in incident["alert_ids"]:
            for ioc, intel in (alerts[alert_id].get("enrichment") or {}).items():
                if intel.get("verdict") not in ("malicious", "suspicious"):
                    continue
                indicator_id = _stix_id("indicator", ioc)
                refs.append(indicator_id)
                objects[indicator_id] = {
                    "type": "indicator",
                    "id": indicator_id,
                    **common,
                    "created_by_ref": identity["id"],
                    "name": ioc,
                    "description": f"{intel['verdict']} according to {', '.join(intel['providers_used'])}",
                    "indicator_types": [
                        "malicious-activity" if intel["verdict"] == "malicious" else "anomalous-activity"
                    ],
                    "pattern": _pattern(ioc, intel["type"]),
                    "pattern_type": "stix",
                    "valid_from": created,
                    "confidence": max(0, min(100, round(intel.get("score", 50)))),
                }
        report_id = _stix_id("report", incident["id"])
        objects[report_id] = {
            "type": "report",
            "id": report_id,
            **common,
            "created_by_ref": identity["id"],
            "name": f"[{incident['priority_tier']}] {incident['title']}",
            "description": f"{incident['id']}, priority score {incident['priority_score']}/100",
            "report_types": ["threat-report"],
            "published": created,
            "object_refs": list(dict.fromkeys(refs)) or [identity["id"]],
        }
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(objects.values())}
    return json.dumps(bundle, ensure_ascii=False, indent=2) + "\n"


def to_navigator(result: dict[str, Any]) -> str:
    """An ATT&CK Navigator layer; a technique's score is that of its worst incident."""
    techniques: dict[str, dict[str, Any]] = {}
    for incident in result["incidents"]:
        for entry in incident["techniques"]:
            cell = techniques.setdefault(
                entry["technique_id"],
                {"techniqueID": entry["technique_id"], "score": 0, "enabled": True, "incidents": []},
            )
            cell["score"] = max(cell["score"], incident["priority_score"])
            cell["incidents"].append(incident["id"])
    for cell in techniques.values():
        incidents = cell.pop("incidents")
        cell["comment"] = f"{len(incidents)} incident(s): {', '.join(incidents[:10])}"
    layer = {
        "name": "SOC Agent Toolkit",
        "versions": {"attack": attack_version().split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Techniques seen in the analysis of {result['generated_at']}",
        "techniques": list(techniques.values()),
        "gradient": {"colors": ["#fff3d6", "#f5a45c", "#a3172b"], "minValue": 0, "maxValue": 100},
        "sorting": 3,
    }
    return json.dumps(layer, ensure_ascii=False, indent=2) + "\n"


_CSV_COLUMNS = (
    "incident_id", "id", "priority_tier", "priority_score", "first_seen", "last_seen", "occurrence_count", "signature",
    "severity", "src_ip", "dest_ip", "host", "user", "techniques", "threat_intel", "malicious_indicators",
    "sigma_rules", "source", "message",
)  # fmt: skip


def _csv_safe(value: Any) -> str:
    """Keep spreadsheets from running log content as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(result: dict[str, Any]) -> str:
    """One row per alert."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(_CSV_COLUMNS)
    for alert in result["alerts"]:
        row = {
            **alert,
            "techniques": " ".join(t["technique_id"] for t in alert.get("mitre", [])),
            "threat_intel": alert["threat_intel"]["verdict"],
            "malicious_indicators": " ".join(alert["threat_intel"]["malicious"]),
            "sigma_rules": "; ".join(hit["title"] for hit in alert.get("sigma", [])),
        }
        writer.writerow([_csv_safe(row.get(column)) for column in _CSV_COLUMNS])
    return buffer.getvalue()


EXPORTERS = {"stix": to_stix, "navigator": to_navigator, "csv": to_csv}
