"""Group related alerts into incidents and recognize attack chains.

Two alerts belong together when they share an entity (a host, an account, an
external address, a domain or a file hash) and are close in time. Entities that
everybody shares (SYSTEM, a broadcast address) do not connect anything, and
low-value alerts can join an incident but not glue two incidents together.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from . import config
from .iocs import is_ip, is_private_ip
from .mitre import merge_techniques, tactic_order
from .playbook import recommended_actions
from .scoring import is_credible, technique_impact, tier_for
from .timeutil import parse_timestamp
from .triage import is_successful_login

_GENERIC_USERS = {
    "", "-", "system", "root", "n/a", "unknown", "anonymous logon", "anonymous", "local service", "network service",
    "nobody", "guest", "administrator", "admin",  # local ones exist on every machine
     "null", "none", "assumedrole", "awsservice",
}  # fmt: skip


def _is_internet_noise(alert: dict[str, Any]) -> bool:
    """An outside address poking at one of our hosts without a sign of success.

    The target must not connect these, or every scanner that hits a public web
    server would end up in the same incident.
    """
    src = alert.get("src_ip")
    impact = max((technique_impact(t) for t in alert.get("mitre") or []), default=0.0)
    return bool(src and not is_private_ip(src) and impact < 0.4)


def _host_parts(name: str) -> tuple[str, str | None]:
    """("server01", "domain-a.com") for a full name, ("server01", None) for a short one."""
    short, _, domain = name.lower().rstrip(".").partition(".")
    return short, domain or None


def _user_parts(name: str) -> tuple[str, str | None]:
    r"""CORP\ann, ann@corp.example.com -> ("ann", "corp"); ann -> ("ann", None)."""
    name = name.lower()
    if "\\" in name:
        domain, _, user = name.rpartition("\\")
    else:
        user, _, domain = name.partition("@")
    return user, domain.split(".")[0] or None


def _is_personal(user: str) -> bool:
    return user not in _GENERIC_USERS and not user.endswith("$") and not user.startswith(("dwm-", "umfd-"))


def _host_names(alert: dict[str, Any]) -> list[str]:
    return [str(alert[key]) for key in ("host", "src_host", "dest_host") if alert.get(key)]


def _user_names(alert: dict[str, Any]) -> list[str]:
    return [str(user) for user in alert.get("users") or [alert.get("user")] if user]


class Identities:
    """Decides which names mean the same machine or account.

    The full name is the identity: server01.domain-a.com and server01.domain-b.com
    are two machines. A bare "server01" is taken for the full name only when the
    data holds exactly one candidate; with several it stays on its own, because
    guessing would mix evidence of different systems.
    """

    def __init__(self, alerts: list[dict[str, Any]]) -> None:
        self._hosts = self._domains(_host_parts(n) for a in alerts for n in _host_names(a) if not is_ip(n))
        self._users = self._domains(_user_parts(n) for a in alerts for n in _user_names(a))

    @staticmethod
    def _domains(names: Iterable[tuple[str, str | None]]) -> dict[str, set[str]]:
        found: dict[str, set[str]] = {}
        for short, domain in names:
            domains = found.setdefault(short, set())
            if domain:
                domains.add(domain)
        return found

    @staticmethod
    def _resolve(short: str, domain: str | None, known: set[str]) -> str:
        if domain is None and len(known) == 1:
            domain = next(iter(known))
        return f"{short}.{domain}" if domain else short

    def host(self, name: str) -> str:
        if is_ip(name):
            return name
        short, domain = _host_parts(name)
        return self._resolve(short, domain, self._hosts.get(short, set()))

    def user(self, name: str) -> str:
        user, domain = _user_parts(name)
        return self._resolve(user, domain, self._users.get(user, set()))

    def assumptions(self, alerts: list[dict[str, Any]]) -> list[str]:
        """What was assumed about short names in these alerts, for the analyst to check."""
        notes = {}
        for name in (n for a in alerts for n in _host_names(a) if not is_ip(n)):
            short, domain = _host_parts(name)
            known = self._hosts.get(short, set())
            if domain is None and len(known) == 1:
                notes[name.lower()] = f"{name} was taken to be {short}.{next(iter(known))}, the only match in the data"
            elif domain is None and len(known) > 1:
                notes[name.lower()] = f"{name} could be a host in any of {len(known)} domains and was kept separate"
        return list(notes.values())


def _entities(alert: dict[str, Any], names: Identities) -> set[tuple[str, str]]:
    entities: set[tuple[str, str]] = set()
    if alert.get("src_ip"):
        entities.add(("ip", alert["src_ip"]))
    if alert.get("dest_ip") and not (_is_internet_noise(alert) and is_private_ip(alert["dest_ip"])):
        entities.add(("ip", alert["dest_ip"]))
    for name in _host_names(alert):
        entities.add(("ip" if is_ip(name) else "host", names.host(name)))
    entities.update(("user", names.user(name)) for name in _user_names(alert) if _is_personal(_user_parts(name)[0]))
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


def _group(alerts: list[dict[str, Any]], window: timedelta, names: Identities) -> list[list[dict[str, Any]]]:
    spans = [_span(alert) for alert in alerts]
    by_entity: dict[tuple[str, str], list[int]] = {}
    for i, alert in enumerate(alerts):
        for entity in _entities(alert, names):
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
    """An alert with credible evidence for one of the techniques; a mere mention does not count."""
    return lambda alert: any(
        t["technique_id"].startswith(prefixes) and is_credible(t) for t in alert.get("mitre") or []
    )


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


# What the timestamps say about two stages, from strongest to weakest.
ORDER_NOTES = {
    "sequential": "the second stage started after the first was complete",
    "overlapping": "the second stage began before the first was complete, but continued after it",
    "simultaneous": "both stages are too close in time to tell which came first",
    "unknown": "at least one stage has no usable timestamp",
}


def _order(first: dict[str, Any], second: dict[str, Any]) -> tuple[str | None, float | None]:
    """How ``second`` relates to ``first``: (order, seconds in between), or (None, ...) when it came before."""
    complete = parse_timestamp(first.get("established_at") or first.get("first_seen") or first.get("timestamp"))
    span = _span(second)
    if complete is None or span is None:
        return "unknown", None
    gap = (span[0] - complete).total_seconds()
    # Two machines never agree on the time exactly; one log does have an order of its own.
    same_clock = first.get("host") is not None and first.get("host") == second.get("host")
    tolerance = 0 if same_clock else config.CLOCK_SKEW_SECONDS
    if gap > tolerance:
        return "sequential", gap
    if abs(gap) <= tolerance:
        return "simultaneous", gap
    if (span[1] - complete).total_seconds() > tolerance:
        return "overlapping", gap
    return None, gap


def _find_chains(alerts: list[dict[str, Any]], names: Identities) -> list[dict[str, Any]]:
    """Known chains among the alerts, each with what the timestamps prove about its order.

    Only a sequential chain is confirmed. The others are reported as possible,
    and change neither the score nor the title.
    """
    entities = {id(alert): _entities(alert, names) for alert in alerts}
    found = []
    for chain in _CHAINS:
        best: dict[str, Any] | None = None
        ends = [a for a in alerts if chain.stages[1](a)]
        for first in (a for a in alerts if chain.stages[0](a)):
            for second in ends:
                if second is first or not entities[id(first)] & entities[id(second)]:
                    continue
                order, gap = _order(first, second)
                if order is None:
                    continue
                if best is None or list(ORDER_NOTES).index(order) < list(ORDER_NOTES).index(best["order"]):
                    best = {
                        "name": chain.name,
                        "confirmed": order == "sequential",
                        "order": order,
                        "order_note": ORDER_NOTES[order],
                        "gap_seconds": round(gap) if gap is not None else None,
                        "alert_ids": [first["id"], second["id"]],
                        "_chain": chain,
                    }
                if order == "sequential":
                    break
            if best and best["confirmed"]:
                break
        if best:
            found.append(best)
    return sorted(found, key=lambda c: not c["confirmed"])


# --- Incidents --------------------------------------------------------------------------------------


def _collect_entities(alerts: list[dict[str, Any]], names: Identities) -> dict[str, list[str]]:
    """Hosts, accounts and outside addresses, each machine and account once."""
    hosts: dict[str, str] = {}
    users: dict[str, str] = {}
    external: dict[str, None] = {}
    for alert in alerts:
        for name in _host_names(alert):
            key = names.host(name)
            hosts[key] = max(name, hosts.get(key, ""), key=len)
        for key in ("src_ip", "dest_ip"):
            address = alert.get(key)
            if address and is_private_ip(address):
                hosts[address] = address
            elif address:
                external[address] = None
        for name in _user_names(alert):
            users.setdefault(names.user(name), name)
    return {"hosts": list(hosts.values()), "users": list(users.values()), "external_ips": list(external)}


def _title(lead: dict[str, Any], chains: list[_Chain], entities: dict[str, list[str]], count: int) -> str:
    what = chains[0].name if chains else lead.get("derived") or lead["signature"]
    place = lead.get("host") or lead.get("dest_ip") or lead.get("dest_host") or lead.get("src_ip")
    if not place and entities["hosts"]:
        place = entities["hosts"][0]
    title = f"{what} on {place}" if place else what
    return title if chains or count == 1 else f"{title} (+{count - 1} related)"


def _incident(alerts: list[dict[str, Any]], names: Identities) -> dict[str, Any]:
    lead = max(alerts, key=lambda a: a.get("priority_score", 0))
    techniques = merge_techniques(t for a in alerts for t in a.get("mitre") or [])
    techniques.sort(key=lambda t: (is_credible(t), technique_impact(t)), reverse=True)
    seen_tactics = {t["tactic"] for t in techniques if is_credible(t)}
    tactics = [t for t in tactic_order() if t in seen_tactics]
    found = _find_chains(alerts, names)
    chains: list[_Chain] = [c.pop("_chain") for c in found]
    confirmed = [chain for chain, c in zip(chains, found, strict=True) if c["confirmed"]]
    entities = _collect_entities(alerts, names)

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
    if confirmed:
        best = max(confirmed, key=lambda chain: chain.bonus)
        add("attack_chain", best.bonus, best.name)
        if any(chain.floor == "P1" for chain in confirmed) and score < config.TIER_P1_THRESHOLD:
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
        "title": _title(lead, confirmed, entities, len(alerts)),
        "priority_score": score,
        "priority_tier": tier_for(score),
        "score_breakdown": breakdown,
        "first_seen": min((s for s in starts if s), default=None),
        "last_seen": max((s for s in ends if s), default=None),
        "alert_count": len(alerts),
        "event_count": sum(a.get("occurrence_count", 1) for a in alerts),
        "attack_chains": found,
        "assumptions": names.assumptions(alerts),
        "tactics": tactics,
        "techniques": techniques,
        "entities": entities,
        "threat_intel": intel,
        "recommended_actions": recommended_actions([t for t in techniques if is_credible(t)], intel),
        "alert_ids": [a["id"] for a in alerts],
        "fingerprints": fingerprints,
    }


def correlate_alerts(alerts: list[dict[str, Any]], window_minutes: int | None = None) -> list[dict[str, Any]]:
    """Turn triaged alerts into incidents, most urgent first. Every alert is in exactly one."""
    window = timedelta(minutes=config.CORRELATION_WINDOW_MINUTES if window_minutes is None else window_minutes)
    names = Identities(alerts)
    incidents = [_incident(group, names) for group in _group(alerts, window, names)]
    incidents.sort(key=lambda i: (-i["priority_score"], i["first_seen"] or ""))
    return incidents
