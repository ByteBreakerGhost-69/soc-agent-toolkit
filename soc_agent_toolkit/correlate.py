"""Group related alerts into incidents and recognize attack chains.

Two alerts belong together when they share an entity (a host, an account, an
external address, a domain or a file hash) and are close in time. Entities that
everybody shares (SYSTEM, a broadcast address) do not connect anything, and
low-value alerts can join an incident but not glue two incidents together.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from . import config
from .iocs import is_ip, is_private_ip
from .mitre import tactic_order
from .playbook import recommended_actions
from .scoring import technique_impact, tier_for
from .timeutil import parse_timestamp
from .triage import is_successful_login

_GENERIC_USERS = {
    "", "-", "system", "root", "n/a", "unknown", "anonymous logon", "anonymous", "local service", "network service",
    "nobody", "guest", "null", "none", "assumedrole", "awsservice",
}  # fmt: skip


def _is_internet_noise(alert: dict[str, Any]) -> bool:
    """An outside address poking at one of our hosts without a sign of success.

    The target must not connect these, or every scanner that hits a public web
    server would end up in the same incident.
    """
    src = alert.get("src_ip")
    impact = max((technique_impact(t) for t in alert.get("mitre") or []), default=0.0)
    return bool(src and not is_private_ip(src) and impact < 0.4)


def _entities(alert: dict[str, Any]) -> set[tuple[str, str]]:
    entities: set[tuple[str, str]] = set()
    if alert.get("src_ip"):
        entities.add(("ip", alert["src_ip"]))
    if alert.get("dest_ip") and not (_is_internet_noise(alert) and is_private_ip(alert["dest_ip"])):
        entities.add(("ip", alert["dest_ip"]))
    for key in ("host", "src_host", "dest_host"):
        if alert.get(key):
            name = str(alert[key]).lower()
            entities.add(("ip", name) if is_ip(name) else ("host", _short_host(name)))
    for user in alert.get("users") or [alert.get("user")]:
        name = _short_user(str(user or ""))
        if name not in _GENERIC_USERS and not name.endswith("$") and not name.startswith(("dwm-", "umfd-")):
            entities.add(("user", name))
    iocs = alert.get("iocs") or {}
    entities.update(("hash", h) for h in iocs.get("hashes", []))
    # Benign domains and addresses appear everywhere; only flagged ones connect.
    intel = alert.get("threat_intel") or {}
    entities.update(("ioc", ioc) for verdict in ("malicious", "suspicious") for ioc in intel.get(verdict, []))
    return {e for e in entities if e[1] not in ("0.0.0.0", "255.255.255.255", "127.0.0.1", "::1", "localhost")}  # noqa: S104  # nosec B104


def _is_bridge(alert: dict[str, Any]) -> bool:
    return bool(
        alert.get("severity", 0) >= 4
        or alert.get("mitre")
        or alert.get("sigma")
        or alert.get("threat_intel", {}).get("verdict") in ("malicious", "suspicious")
    )


def _span(alert: dict[str, Any]) -> tuple[datetime, datetime] | None:
    first = parse_timestamp(alert.get("first_seen") or alert.get("timestamp"))
    last = parse_timestamp(alert.get("last_seen") or alert.get("timestamp"))
    return (first, last or first) if first else None


class _Union:
    def __init__(self, size: int) -> None:
        self.parent = list(range(size))

    def find(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def join(self, a: int, b: int) -> None:
        self.parent[self.find(b)] = self.find(a)


def _group(alerts: list[dict[str, Any]], window: timedelta) -> list[list[dict[str, Any]]]:
    spans = [_span(alert) for alert in alerts]
    by_entity: dict[tuple[str, str], list[int]] = {}
    for i, alert in enumerate(alerts):
        for entity in _entities(alert):
            by_entity.setdefault(entity, []).append(i)

    def ordered(indices: list[int]) -> list[int]:
        return sorted(indices, key=lambda i: (spans[i] is None, spans[i][0].timestamp() if spans[i] else 0))  # type: ignore[index]

    def close(earlier_end: datetime | None, i: int) -> bool:
        span = spans[i]
        if span is None or earlier_end is None:
            return span is None and earlier_end is None
        return span[0] - earlier_end <= window

    union = _Union(len(alerts))
    bridges = [_is_bridge(alert) for alert in alerts]
    minor_links: dict[int, int] = {}
    for indices in by_entity.values():
        previous: int | None = None
        end: datetime | None = None
        for i in ordered(indices):
            span = spans[i]
            if not bridges[i]:
                if previous is not None and close(end, i):
                    minor_links.setdefault(i, previous)
                continue
            if previous is not None and close(end, i):
                union.join(previous, i)
                end = max(end, span[1]) if end and span else end
            else:
                end = span[1] if span else None
            previous = i
    # A minor alert joins the first incident it touches, after those are fixed.
    for minor, target in minor_links.items():
        union.join(target, minor)

    groups: dict[int, list[dict[str, Any]]] = {}
    for i in ordered(list(range(len(alerts)))):
        groups.setdefault(union.find(i), []).append(alerts[i])
    return list(groups.values())


# --- Attack chains ------------------------------------------------------------------------------

Stage = Callable[[dict[str, Any]], bool]


def _has(*prefixes: str) -> Stage:
    return lambda alert: any(t["technique_id"].startswith(prefixes) for t in alert.get("mitre") or [])


@dataclass(frozen=True)
class _Chain:
    name: str
    stages: tuple[Stage, ...]
    bonus: int
    floor: str | None = None


_CREDENTIAL_THEFT = _has("T1003", "T1558", "T1555", "T1552")
_LATERAL = _has("T1021", "T1550", "T1570")
_CHAINS = (
    _Chain("Security controls or backups disabled before encryption", (_has("T1490", "T1685"), _has("T1486")), 20, "P1"),
    _Chain("Login brute force followed by a successful login", (_has("T1110"), is_successful_login), 20, "P1"),
    _Chain("Stolen credentials used for lateral movement", (_CREDENTIAL_THEFT, _LATERAL), 15, "P1"),
    _Chain("Exploited service leading to code execution", (_has("T1190"), _has("T1059", "T1505.003", "T1204")), 15),
    _Chain("Phishing leading to code execution", (_has("T1566"), _has("T1059", "T1204")), 15),
    _Chain("Command and control followed by exfiltration", (_has("T1071", "T1090"), _has("T1041", "T1567", "T1048")), 15),
    _Chain("Execution followed by command and control", (_has("T1059", "T1204"), _has("T1071", "T1105")), 10),
)  # fmt: skip


def _find_chains(alerts: list[dict[str, Any]]) -> list[tuple[_Chain, list[dict[str, Any]]]]:
    """Chains whose stages happen in order; alerts without a time prove no order."""
    timed = [(span, alert, _entities(alert)) for alert in alerts if (span := _span(alert))]
    found = []
    for chain in _CHAINS:
        starts = [item for item in timed if chain.stages[0](item[1])]
        ends = [item for item in timed if chain.stages[1](item[1])]
        pair = next(
            (
                [a, b]
                for span_a, a, entities_a in starts
                for span_b, b, entities_b in ends
                if b is not a and span_b[1] >= span_a[0] and entities_a & entities_b
            ),
            None,
        )
        if pair:
            found.append((chain, pair))
    return found


# --- Incidents --------------------------------------------------------------------------------------


def _short_host(name: str) -> str:
    return name.lower() if is_ip(name) else name.lower().split(".")[0]


def _short_user(name: str) -> str:
    return name.lower().rsplit("\\", 1)[-1].split("@")[0]


def _collect_entities(alerts: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Hosts, accounts and outside addresses; FS01 and fs01.corp.example are one host."""
    hosts: dict[str, str] = {}
    users: dict[str, str] = {}
    external: dict[str, None] = {}
    for alert in alerts:
        for key in ("host", "src_host", "dest_host"):
            if alert.get(key):
                name = str(alert[key])
                hosts[_short_host(name)] = max(name, hosts.get(_short_host(name), ""), key=len)
        for key in ("src_ip", "dest_ip"):
            address = alert.get(key)
            if address and is_private_ip(address):
                hosts[address] = address
            elif address:
                external[address] = None
        for user in alert.get("users") or [alert.get("user")]:
            if user:
                users.setdefault(_short_user(str(user)), str(user))
    return {"hosts": list(hosts.values()), "users": list(users.values()), "external_ips": list(external)}


def _title(lead: dict[str, Any], chains: list[Any], entities: dict[str, list[str]], count: int) -> str:
    what = chains[0][0].name if chains else lead.get("derived") or lead["signature"]
    place = lead.get("host") or lead.get("dest_ip") or lead.get("dest_host") or lead.get("src_ip")
    if not place and entities["hosts"]:
        place = entities["hosts"][0]
    title = f"{what} on {place}" if place else what
    return title if chains or count == 1 else f"{title} (+{count - 1} related)"


def _incident(alerts: list[dict[str, Any]]) -> dict[str, Any]:
    lead = max(alerts, key=lambda a: a.get("priority_score", 0))
    techniques = list({t["technique_id"]: t for a in alerts for t in a.get("mitre") or []}.values())
    techniques.sort(key=technique_impact, reverse=True)
    seen_tactics = {t["tactic"] for t in techniques}
    tactics = [t for t in tactic_order() if t in seen_tactics]
    chains = _find_chains(alerts)
    entities = _collect_entities(alerts)

    score = lead.get("priority_score", 0)
    breakdown = [{"factor": "lead_alert", "points": score, "reason": f"highest alert: {lead['signature']}"}]

    def add(factor: str, points: int, reason: str) -> None:
        nonlocal score
        points = min(points, 100 - score)
        if points > 0:
            breakdown.append({"factor": factor, "points": points, "reason": reason})
            score += points

    if len(tactics) > 1:
        add("tactics", min(12, 4 * (len(tactics) - 1)), f"{len(tactics)} ATT&CK tactics in one incident")
    if chains:
        best = max((chain for chain, _ in chains), key=lambda chain: chain.bonus)
        add("attack_chain", best.bonus, best.name)
        if any(chain.floor == "P1" for chain, _ in chains) and score < config.TIER_P1_THRESHOLD:
            add("minimum", config.TIER_P1_THRESHOLD - score, "this attack chain is always P1")

    verdicts = {a.get("threat_intel", {}).get("verdict") for a in alerts}
    intel = next((v for v in ("malicious", "suspicious", "clean") if v in verdicts), "unknown")
    fingerprints = sorted({a["fingerprint"] for a in alerts})
    first = [s[0] for a in alerts if (s := _span(a))]
    starts = [a.get("first_seen") or a.get("timestamp") for a in alerts]
    ends = [a.get("last_seen") or a.get("timestamp") for a in alerts]
    # The start time keeps the same pattern on another day a different incident.
    identity = "|".join([fingerprints[0], min(first).isoformat() if first else "", *fingerprints])
    return {
        "id": "INC-" + hashlib.sha256(identity.encode()).hexdigest()[:8].upper(),
        "title": _title(lead, chains, entities, len(alerts)),
        "priority_score": score,
        "priority_tier": tier_for(score),
        "score_breakdown": breakdown,
        "first_seen": min((s for s in starts if s), default=None),
        "last_seen": max((s for s in ends if s), default=None),
        "alert_count": len(alerts),
        "event_count": sum(a.get("occurrence_count", 1) for a in alerts),
        "attack_chains": [
            {"name": chain.name, "alert_ids": [a["id"] for a in members]} for chain, members in chains
        ],
        "tactics": tactics,
        "techniques": techniques,
        "entities": entities,
        "threat_intel": intel,
        "recommended_actions": recommended_actions(techniques, intel),
        "alert_ids": [a["id"] for a in alerts],
        "fingerprints": fingerprints,
    }


def correlate_alerts(alerts: list[dict[str, Any]], window_minutes: int | None = None) -> list[dict[str, Any]]:
    """Turn triaged alerts into incidents, most urgent first. Every alert is in exactly one."""
    window = timedelta(minutes=config.CORRELATION_WINDOW_MINUTES if window_minutes is None else window_minutes)
    incidents = [_incident(group) for group in _group(alerts, window)]
    incidents.sort(key=lambda i: (-i["priority_score"], i["first_seen"] or ""))
    return incidents
