"""Explainable 0-100 priority score.

Every point has a named reason in ``score_breakdown``, so an analyst can see and
dispute why an alert ranks where it does. The factors and their maxima:

  severity      0-50   what the sensor said, linear
  technique     0-20   how much damage the ATT&CK technique usually leads to
  threat intel  0-20   verdicts of the reputation providers
  sigma         0-15   level of the best matching detection rule
  repetition    0-10   logarithmic, so noise cannot shout its way to P1
  asset         0-25   the weight given in the assets file

Tiers: P1 from 75, P2 from 50, P3 from 25, P4 below. Two situations have a
minimum tier regardless of the sum, because waiting for more evidence is the
wrong reaction to them (see ``_floor``).
"""

from __future__ import annotations

import math
from typing import Any

from . import config

TIERS = ("P1", "P2", "P3", "P4")

# Impact of a technique, 0-1. Anything not listed gets the value of its tactic.
_TECHNIQUE_IMPACT = {
    "T1486": 1.0, "T1485": 1.0, "T1490": 1.0,
    "T1003": 0.85, "T1558.001": 1.0, "T1003.006": 1.0, "T1003.003": 1.0,
    "T1685": 0.75, "T1055": 0.75, "T1505.003": 0.9, "T1550.002": 0.85, "T1207": 1.0,
    "T1041": 0.8, "T1567": 0.8, "T1071": 0.75, "T1059.001": 0.6, "T1059.004": 0.75,
    "T1190": 0.6, "T1110": 0.4, "T1046": 0.2, "T1078": 0.5, "T1053": 0.45, "T1136": 0.45, "T1496": 0.45,
}  # fmt: skip
_TACTIC_IMPACT = {
    "Impact": 0.8, "Exfiltration": 0.8, "Credential Access": 0.65, "Lateral Movement": 0.7,
    "Command and Control": 0.65, "Privilege Escalation": 0.6, "Defense Impairment": 0.6, "Persistence": 0.5,
    "Execution": 0.5, "Stealth": 0.45, "Collection": 0.45, "Initial Access": 0.45,
    "Discovery": 0.25, "Resource Development": 0.2, "Reconnaissance": 0.15,
}  # fmt: skip
HIGH_IMPACT = 0.85
_SIGMA_LEVEL = {"critical": 1.0, "high": 0.7, "medium": 0.4, "low": 0.15, "informational": 0.0}


# How much of a technique's impact counts, by the confidence that it happened.
_CONFIDENCE = {"high": 1.0, "medium": 0.9, "low": 0.1}


def is_credible(entry: dict[str, Any]) -> bool:
    """False when a text merely mentions the technique."""
    return entry.get("confidence", "high") != "low"


def technique_impact(entry: dict[str, Any]) -> float:
    tid = entry["technique_id"]
    for key in (tid, tid.split(".")[0]):
        if key in _TECHNIQUE_IMPACT:
            return _TECHNIQUE_IMPACT[key]
    return max((_TACTIC_IMPACT.get(t, 0.3) for t in entry.get("tactics") or [entry.get("tactic")]), default=0.3)


def tier_for(score: int) -> str:
    if score >= config.TIER_P1_THRESHOLD:
        return "P1"
    if score >= config.TIER_P2_THRESHOLD:
        return "P2"
    return "P3" if score >= config.TIER_P3_THRESHOLD else "P4"


def at_least(tier: str, minimum: str) -> bool:
    """True when ``tier`` is as urgent as ``minimum`` or more."""
    return TIERS.index(tier) <= TIERS.index(minimum)


def _floor(severity: int, impact: float, intel: str) -> tuple[int, str] | None:
    if severity >= 9 and impact >= HIGH_IMPACT:
        return config.TIER_P1_THRESHOLD, "critical severity with a high-impact technique is always P1"
    if intel == "malicious" and severity >= 7:
        return config.TIER_P2_THRESHOLD, "confirmed malicious indicator on a high-severity alert is at least P2"
    return None


def score_alert(
    alert: dict[str, Any], asset_criticality: dict[str, int] | None = None
) -> tuple[int, list[dict[str, Any]]]:
    """Return (score, breakdown); the breakdown's points add up to the score."""
    breakdown: list[dict[str, Any]] = []

    def add(factor: str, points: float, reason: str) -> None:
        if round(points):
            breakdown.append({"factor": factor, "points": round(points), "reason": reason})

    severity = alert.get("severity", 5)
    add("severity", severity / 10 * config.SCORE_SEVERITY_MAX, f"severity {severity}/10")

    techniques = alert.get("mitre") or []
    impact = 0.0
    if techniques:
        def weight(entry: dict[str, Any]) -> float:
            return technique_impact(entry) * _CONFIDENCE[entry.get("confidence", "high")]

        top = max(techniques, key=weight)
        note = f" ({top['basis']}, {top['confidence']} confidence)" if "confidence" in top else ""
        add("technique", weight(top) * config.SCORE_TECHNIQUE_MAX, f"{top['technique_id']} {top['technique']}{note}")
        # Only credible techniques can trigger a minimum tier.
        impact = max((technique_impact(t) for t in techniques if is_credible(t)), default=0.0)

    intel = alert.get("threat_intel") or {}
    verdict = intel.get("verdict", "unknown")
    if verdict in ("malicious", "suspicious"):
        iocs = intel.get(verdict, [])
        share = 1.0 if verdict == "malicious" else 0.4
        shown = ", ".join(iocs[:3]) + (f" and {len(iocs) - 3} more" if len(iocs) > 3 else "")
        old = set(iocs) <= set(intel.get("stale") or [])
        share *= 0.5 if old else 1.0
        note = " (provider data is old, counted half)" if old else ""
        add("threat_intel", share * config.SCORE_INTEL_MAX, f"{verdict} indicator: {shown}{note}")

    sigma = alert.get("sigma") or []
    if sigma:
        best = max(sigma, key=lambda hit: _SIGMA_LEVEL.get(hit["level"], 0))
        add("sigma", _SIGMA_LEVEL.get(best["level"], 0) * config.SCORE_SIGMA_MAX, f"{best['level']} rule: {best['title']}")

    count = alert.get("occurrence_count", 1)
    if count > 1:
        add("repetition", min(config.SCORE_REPEAT_MAX, 1.5 * math.log2(count)), f"seen {count} times")

    if asset_criticality:
        weights = {
            str(alert[key]): asset_criticality[str(alert[key]).lower()]
            for key in ("src_ip", "dest_ip", "host", "src_host", "dest_host", "user")
            if alert.get(key) and str(alert[key]).lower() in asset_criticality
        }
        if weights:
            asset = max(weights, key=lambda name: weights[name])
            add("asset", min(config.SCORE_ASSET_MAX, weights[asset]), f"critical asset {asset}")

    score = max(0, min(100, sum(item["points"] for item in breakdown)))
    excess = sum(item["points"] for item in breakdown) - score
    if excess > 0:
        breakdown.append({"factor": "cap", "points": -excess, "reason": "score is capped at 100"})
    floor = _floor(severity, impact, "stale" if verdict == "malicious" and old else verdict)
    if floor and score < floor[0]:
        breakdown.append({"factor": "minimum", "points": floor[0] - score, "reason": floor[1]})
        score = floor[0]
    return score, breakdown
