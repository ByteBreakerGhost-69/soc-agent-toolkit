"""Deduplicate, score and rank alerts."""

from __future__ import annotations

import difflib
import hashlib
import re
from collections import Counter
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any

from . import config
from .enrichment import summarize_intel
from .iocs import is_private_ip, merge_iocs
from .logging_setup import get_logger
from .mitre import merge_techniques, technique, with_evidence
from .scoring import score_alert, tier_for
from .timeutil import parse_timestamp, to_iso

logger = get_logger(__name__)

MAX_RELATED_IDS = 100
# Signatures that say nothing about what happened; the message decides instead.
_GENERIC_SIGNATURES = {"unspecified", "unknown", "alert", "event", "generic", "log", ""}


def alert_signature(alert: dict[str, Any]) -> str:
    signature = str(alert.get("signature") or "").strip()
    if signature.lower() in _GENERIC_SIGNATURES:
        return str(alert.get("message") or alert.get("raw") or signature)[:120]
    return signature


def _command_shape(alert: dict[str, Any]) -> str:
    """The command line without its numbers: a PID may differ, the command may not."""
    return re.sub(r"\d+", "#", str(alert.get("command_line") or "")).lower()


def fingerprint(alert: dict[str, Any]) -> str:
    """Identity of "the same thing happening in the same place", stable across runs."""
    parts = [alert_signature(alert).lower(), _command_shape(alert)]
    parts += [str(alert.get(k) or "") for k in ("src_ip", "dest_ip", "host")]
    return hashlib.sha256("|".join(parts).encode("utf-8", "replace")).hexdigest()[:16]


@lru_cache(maxsize=65536)
def _similar(a: str, b: str, threshold: float) -> bool:
    if a == b:
        return True
    # "Event 4624" and "Event 4625", or two CVEs, read alike but are not alike.
    if re.findall(r"\d+", a) != re.findall(r"\d+", b):
        return False
    matcher = difflib.SequenceMatcher(None, a, b)
    return matcher.quick_ratio() >= threshold and matcher.ratio() >= threshold


class _Group:
    def __init__(self, alert: dict[str, Any], when: datetime | None) -> None:
        self.signature = alert_signature(alert).lower()
        self.members = [alert]
        self.last = when

    def accepts(self, signature: str, when: datetime | None, window: timedelta, threshold: float) -> bool:
        if (self.last is None) != (when is None):
            return False
        if self.last is not None and when is not None and when - self.last > window:
            return False
        return _similar(self.signature, signature, threshold)

    def add(self, alert: dict[str, Any], when: datetime | None) -> None:
        self.members.append(alert)
        self.last = when

    def merged(self) -> dict[str, Any]:
        """One alert for the group: the most severe member plus everybody's evidence."""
        members = self.members
        lead = dict(max(members, key=lambda a: a.get("severity", 0)))
        times = sorted(t for t in (parse_timestamp(a.get("timestamp")) for a in members) if t)
        # A login attack exists only from the failure that completes the pattern.
        needed = config.BRUTE_FORCE_THRESHOLD if is_failed_login(lead) and len(members) > 1 else 1
        established = times[needed - 1] if len(times) >= needed else None
        users = Counter(a["user"] for a in members if a.get("user"))
        lead.update(
            occurrence_count=len(members),
            first_seen=to_iso(times[0]) if times else None,
            last_seen=to_iso(times[-1]) if times else None,
            established_at=to_iso(established),
            related_ids=[a["id"] for a in members if a.get("id") is not None][:MAX_RELATED_IDS],
            users=[user for user, _ in users.most_common(50)],
            user_count=len(users),
        )
        if len(members) > 1:
            if any("iocs" in a for a in members):
                lead["iocs"] = merge_iocs(*(a.get("iocs") or {} for a in members))
            lead["mitre"] = merge_techniques(t for a in members for t in a.get("mitre") or [])
            lead["sigma"] = list({hit["id"]: hit for a in members for hit in a.get("sigma") or []}.values())
        lead["fingerprint"] = fingerprint(lead)
        return lead


def dedup_alerts(
    alerts: list[dict[str, Any]],
    time_window_minutes: int | None = None,
    fuzzy_threshold: float | None = None,
) -> list[dict[str, Any]]:
    """Merge alerts with the same endpoints and (nearly) the same signature.

    Alerts join a group while each one follows the previous within the window.
    Alerts with and without a timestamp are never merged with each other.
    """
    window = timedelta(
        minutes=config.DEDUP_TIME_WINDOW_MINUTES if time_window_minutes is None else time_window_minutes
    )
    threshold = config.DEDUP_FUZZY_SIGNATURE_THRESHOLD if fuzzy_threshold is None else fuzzy_threshold

    timed = [(alert, parse_timestamp(alert.get("timestamp"))) for alert in alerts]
    timed.sort(key=lambda pair: (pair[1] is None, pair[1].timestamp() if pair[1] else 0))
    buckets: dict[tuple[Any, ...], list[_Group]] = {}
    groups: list[_Group] = []
    for alert, when in timed:
        key = tuple(alert.get(k) for k in ("src_ip", "src_host", "dest_ip", "dest_host", "host"))
        key += (_command_shape(alert),)
        bucket = buckets.setdefault(key, [])
        signature = alert_signature(alert).lower()
        for group in reversed(bucket):
            if group.accepts(signature, when, window, threshold):
                group.add(alert, when)
                break
        else:
            group = _Group(alert, when)
            bucket.append(group)
            groups.append(group)
    logger.info("Deduplicated %d alert(s) into %d", len(alerts), len(groups))
    return [group.merged() for group in groups]


_FAILED_LOGIN_RE = re.compile(
    r"failed (?:log[io]n|password|publickey|auth)|(?:log[io]n|auth\w*) fail|invalid (?:user|password)"
    r"|pre-authentication failed|consolelogin failed",
    re.IGNORECASE,
)
_SUCCESS_LOGIN_RE = re.compile(
    r"successful log[io]n|accepted (?:password|publickey)|log[io]n success|consolelogin$", re.IGNORECASE
)


def is_failed_login(alert: dict[str, Any]) -> bool:
    return bool(_FAILED_LOGIN_RE.search(str(alert.get("signature") or "")))


def is_successful_login(alert: dict[str, Any]) -> bool:
    return bool(_SUCCESS_LOGIN_RE.search(str(alert.get("signature") or "")))


def detect_login_attacks(alerts: list[dict[str, Any]]) -> None:
    """Recognize brute force and password spraying in repeated login failures.

    Single failures are noise; the pattern only exists after deduplication.
    """
    for alert in alerts:
        count = alert.get("occurrence_count", 1)
        if count < config.BRUTE_FORCE_THRESHOLD or not is_failed_login(alert):
            continue
        users = alert.get("user_count", 0)
        spraying = users >= config.SPRAY_USER_THRESHOLD
        entry = technique("T1110.003" if spraying else "T1110")
        reason = f"{count} failed logins" + (f" against {users} accounts" if spraying else "")
        if entry:
            proven = with_evidence(entry, "login_pattern", reason)
            alert["mitre"] = merge_techniques([proven, *(alert.get("mitre") or [])])
        source = alert.get("src_ip")
        # One account failing from inside is more often an expired password than an attack.
        internal_single = users <= 1 and source is not None and is_private_ip(source)
        alert["severity"] = max(alert.get("severity", 0), 8 if spraying else 5 if internal_single else 7)
        alert["derived"] = reason


def triage_alerts(
    alerts: list[dict[str, Any]],
    asset_criticality: dict[str, int] | None = None,
    dedup: bool = True,
) -> list[dict[str, Any]]:
    """Deduplicate, score and sort, most urgent first."""
    assets = {str(name).lower(): weight for name, weight in (asset_criticality or {}).items()}
    if dedup:
        working = dedup_alerts(alerts)
        detect_login_attacks(working)
    else:
        working = [dict(alert) for alert in alerts]
    for alert in working:
        alert.setdefault("fingerprint", fingerprint(alert))
        alert["threat_intel"] = summarize_intel(alert.get("enrichment") or {})
        alert["priority_score"], alert["score_breakdown"] = score_alert(alert, assets)
        alert["priority_tier"] = tier_for(alert["priority_score"])
    working.sort(key=lambda a: (-a["priority_score"], a.get("first_seen") or ""))
    return working
