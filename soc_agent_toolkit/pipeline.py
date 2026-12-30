"""End-to-end analysis: parse, map, detect, deduplicate, enrich, score, correlate, summarize."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from . import correlate, enrichment, mitre, network, parser, sigma, summarizer, triage
from .logging_setup import get_logger
from .scoring import TIERS
from .timeutil import now_iso

logger = get_logger(__name__)

SCHEMA_VERSION = "2.1"
_INTERNAL_FIELDS = ("event", "technique_hints")


def prepare_alerts(
    alerts: list[dict[str, Any]], rules: sigma.RuleSet | None = None, use_stix_mitre: bool = False
) -> list[dict[str, Any]]:
    """Add Sigma hits and ATT&CK techniques to parsed alerts."""
    if rules is not None:
        alerts = [sigma.apply_rules(alert, rules) for alert in alerts]
    return [mitre.enrich_alert_with_mitre(alert, use_stix=use_stix_mitre) for alert in alerts]


def run_pipeline(
    raw_input: str | list[Any] | dict[str, Any] | parser.ParseResult,
    asset_criticality: dict[str, int] | None = None,
    *,
    rules: sigma.RuleSet | None = None,
    use_builtin_rules: bool = True,
    use_stix_mitre: bool = False,
    offline: bool = False,
    no_lookups: bool = False,
    use_ai: bool = False,
    progress_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Analyze raw logs and return a JSON-serializable result.

    ``offline=True`` guarantees that nothing leaves the machine: every function that
    could open a connection refuses to (network.py). ``no_lookups=True`` skips only
    the reputation providers. ``use_ai=True`` lets the chosen AI provider write the
    summary; that sends redacted incident data to it.
    """
    with network.offline(offline):
        return _run(
            raw_input, asset_criticality, rules, use_builtin_rules, use_stix_mitre, no_lookups or offline, use_ai,
            progress_callback or (lambda message: None),
        )  # fmt: skip


def _run(
    raw_input: str | list[Any] | dict[str, Any] | parser.ParseResult,
    asset_criticality: dict[str, int] | None,
    rules: sigma.RuleSet | None,
    use_builtin_rules: bool,
    use_stix_mitre: bool,
    no_lookups: bool,
    use_ai: bool,
    progress: Callable[[str], None],
) -> dict[str, Any]:
    offline = network.is_offline()
    progress("Parsing events")
    parsed = raw_input if isinstance(raw_input, parser.ParseResult) else parser.parse_events(raw_input)

    progress("Running detection rules and mapping ATT&CK")
    if rules is None and use_builtin_rules:
        rules = sigma.load_rules()
    alerts = prepare_alerts(parsed.alerts, rules, use_stix_mitre)

    progress("Deduplicating")
    alerts = triage.dedup_alerts(alerts)
    triage.detect_login_attacks(alerts)

    if no_lookups:
        alerts = [{**alert, "enrichment": {}} for alert in alerts]
    else:
        progress("Checking indicators")
        alerts = enrichment.enrich_alerts(alerts)

    progress("Scoring and correlating")
    alerts = triage.triage_alerts(alerts, asset_criticality, dedup=False)
    incidents = correlate.correlate_alerts(alerts)
    incident_of = {alert_id: incident["id"] for incident in incidents for alert_id in incident["alert_ids"]}
    for alert in alerts:
        alert["incident_id"] = incident_of[alert["id"]]
        for name in _INTERNAL_FIELDS:
            alert.pop(name, None)

    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": now_iso(),
        "offline": offline,
        "stats": {
            "events": len(parsed.alerts),
            "alerts": len(alerts),
            "incidents": len(incidents),
            "skipped": len(parsed.skipped),
            "formats": parsed.formats,
            "alert_tiers": _count_tiers(alerts),
            "incident_tiers": _count_tiers(incidents),
        },
        "skipped": parsed.skipped[:50],
        "incidents": incidents,
        "alerts": alerts,
    }
    progress("Writing summary")
    result["summary"], result["summary_source"] = summarizer.summarize(result, use_ai=use_ai)
    logger.info("Analysis complete: %d incident(s)", len(incidents))
    return result


def _count_tiers(items: list[dict[str, Any]]) -> dict[str, int]:
    return {tier: sum(1 for item in items if item["priority_tier"] == tier) for tier in TIERS}
