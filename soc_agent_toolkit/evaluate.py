"""Measure detection and prioritization against labeled scenarios.

A dataset is a JSON file, or a directory of them, holding one scenario or a list:

    {"name": "...", "malicious": true, "category": "...", "events": [...],
     "expected_incidents": 1, "assets": {...}, "intel": {"203.0.113.9": "malicious"}}

A scenario counts as detected when an incident reaches the threshold tier.
``intel`` stands in for provider verdicts, so that a run needs no network and
always gives the same numbers.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from . import correlate, network, parser, pipeline, sigma, triage
from .scoring import TIERS, at_least


class DatasetError(ValueError):
    """The dataset cannot be used; the message is meant for the user."""


def load_dataset(path: str | Path) -> list[dict[str, Any]]:
    root = Path(path)
    files = sorted(root.rglob("*.json")) if root.is_dir() else [root]
    scenarios: list[dict[str, Any]] = []
    for file in files:
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise DatasetError(f"Cannot read {file}: {type(exc).__name__}") from exc
        for scenario in data if isinstance(data, list) else [data]:
            if not isinstance(scenario, dict) or not isinstance(scenario.get("malicious"), bool) or not scenario.get("events"):
                raise DatasetError(f"{file}: every scenario needs 'malicious' (true or false) and 'events'")
            scenarios.append(scenario)
    if not scenarios:
        raise DatasetError(f"No scenarios found in {path}")
    return scenarios


def _run(scenario: dict[str, Any], rules: sigma.RuleSet) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    events = scenario["events"]
    raw = "\n".join(e if isinstance(e, str) else json.dumps(e) for e in events)
    alerts = triage.dedup_alerts(pipeline.prepare_alerts(parser.parse_events(raw).alerts, rules))
    triage.detect_login_attacks(alerts)
    intel = scenario.get("intel") or {}
    for alert in alerts:
        seen = {alert.get("src_ip"), alert.get("dest_ip"), *(v for group in alert["iocs"].values() for v in group)}
        alert["enrichment"] = {
            ioc: {"verdict": verdict, "providers_used": ["dataset"]} for ioc, verdict in intel.items() if ioc in seen
        }
    alerts = triage.triage_alerts(alerts, scenario.get("assets"), dedup=False)
    return alerts, correlate.correlate_alerts(alerts)


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 3) if whole else None


def evaluate(scenarios: list[dict[str, Any]], rules: sigma.RuleSet | None = None, threshold: str = "P2") -> dict[str, Any]:
    rules = rules or sigma.load_rules()
    outcomes: Counter[str] = Counter()
    tiers: dict[str, Counter[str]] = {"malicious": Counter(), "benign": Counter()}
    details, wrong_grouping = [], []
    capped = scored = 0
    with network.offline():
        for number, scenario in enumerate(scenarios, 1):
            alerts, incidents = _run(scenario, rules)
            best = incidents[0] if incidents else None
            tier = best["priority_tier"] if best else "P4"
            flagged = at_least(tier, threshold)
            malicious = scenario["malicious"]
            outcome = ("tp" if flagged else "fn") if malicious else ("fp" if flagged else "tn")
            outcomes[outcome] += 1
            tiers["malicious" if malicious else "benign"][tier] += 1
            scored += len(alerts)
            capped += sum(1 for a in alerts if any(i["factor"] == "cap" for i in a["score_breakdown"]))
            name = str(scenario.get("name") or f"scenario {number}")
            expected = scenario.get("expected_incidents")
            if expected is not None and expected != len(incidents):
                wrong_grouping.append({"name": name, "expected": expected, "found": len(incidents)})
            details.append(
                {
                    "name": name,
                    "category": scenario.get("category"),
                    "malicious": malicious,
                    "outcome": outcome,
                    "tier": tier,
                    "score": best["priority_score"] if best else 0,
                }
            )
    tp, fp, fn, tn = (outcomes[k] for k in ("tp", "fp", "fn", "tn"))
    grouped = sum(1 for s in scenarios if s.get("expected_incidents") is not None)
    return {
        "scenarios": len(scenarios),
        "threshold": threshold,
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, tp + fn),
        "tiers": {label: {t: counts[t] for t in TIERS} for label, counts in tiers.items()},
        "score_cap": {"alerts": scored, "capped": capped, "share": _ratio(capped, scored)},
        "grouping": {"checked": grouped, "wrong": wrong_grouping},
        "errors": [d for d in details if d["outcome"] in ("fp", "fn")],
        "details": details,
    }
