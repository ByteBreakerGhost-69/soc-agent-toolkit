"""Threat-intelligence lookups for IPs, domains and file hashes.

Providers are used when their API key is set: AbuseIPDB (IPs), VirusTotal
(IPs, domains, hashes) and AlienVault OTX (IPs, domains). An IOC nobody could
check stays ``unknown``; a failed lookup is never reported as ``clean``.

Only public indicators leave the network: private addresses and internal
domain names are answered locally.

``enrich_ip`` / ``enrich_domain`` / ``enrich_hash`` look up one IOC and
``enrich_alerts`` a batch, concurrently and once per distinct IOC.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import httpx

from . import config, network, settings
from .cache import get_cache
from .iocs import detect_hash_type, extract_iocs, is_internal_domain, is_ip, is_private_ip
from .logging_setup import get_logger
from .timeutil import normalize_timestamp, now_iso, parse_timestamp

logger = get_logger(__name__)

_VT = "https://www.virustotal.com/api/v3"
_OTX = "https://otx.alienvault.com/api/v1/indicators"
# After a 429 (quota) or 401/403 (bad key) a provider is left alone for this long.
_BACKOFF_SECONDS = {429: 60, 401: 600, 403: 600}
_paused_until: dict[str, float] = {}


@dataclass
class _Request:
    provider: str
    url: str
    headers: dict[str, str]
    parse: Callable[[dict[str, Any]], tuple[dict[str, Any], float | None]]
    params: dict[str, Any] = field(default_factory=dict)


def _key(name: str) -> str | None:
    return settings.api_key(name)


# --- Providers: request and response mapping ---------------------------------------------


# A parser returns (details, score). The score is None when the provider answered
# but has no information: "never reported" is not the same as "clean".


def _parse_abuseipdb(body: dict[str, Any]) -> tuple[dict[str, Any], float | None]:
    data = body["data"]
    score = float(data.get("abuseConfidenceScore") or 0)
    return {
        "abuse_confidence_score": score,
        "total_reports": data.get("totalReports"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "is_tor": data.get("isTor"),
        "data_updated": normalize_timestamp(data.get("lastReportedAt")),
    }, score if score or data.get("totalReports") else None


def _parse_virustotal(body: dict[str, Any]) -> tuple[dict[str, Any], float | None]:
    attributes = body["data"]["attributes"]
    stats = attributes.get("last_analysis_stats") or {}
    details = {"stats": stats, "data_updated": normalize_timestamp(attributes.get("last_analysis_date"))}
    for key in ("country", "as_owner", "registrar", "type_description", "meaningful_name"):
        if attributes.get(key):
            details[key] = attributes[key]
    if not sum(stats.values()):
        return details, None
    return details, min(100.0, stats.get("malicious", 0) * config.VT_MALICIOUS_VOTE_WEIGHT)


def _parse_otx(body: dict[str, Any]) -> tuple[dict[str, Any], float | None]:
    info = body["pulse_info"]
    pulses = info.get("count", 0)
    updated = max((str(p.get("modified") or "") for p in info.get("pulses") or []), default="")
    details = {"pulse_count": pulses, "data_updated": normalize_timestamp(updated)}
    return details, None if not pulses else min(float(config.OTX_SCORE_CAP), pulses * config.OTX_PULSE_WEIGHT)


def _requests_for(kind: str, value: str) -> list[_Request]:
    requests: list[_Request] = []
    abuse, vt, otx = _key("abuseipdb"), _key("virustotal"), _key("otx")
    quoted = quote(value, safe="")
    if abuse and kind == "ip":
        requests.append(
            _Request(
                "abuseipdb",
                "https://api.abuseipdb.com/api/v2/check",
                {"Key": abuse, "Accept": "application/json"},
                _parse_abuseipdb,
                {"ipAddress": value, "maxAgeInDays": 90},
            )
        )
    if vt:
        path = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}[kind]
        requests.append(_Request("virustotal", f"{_VT}/{path}/{quoted}", {"x-apikey": vt}, _parse_virustotal))
    if otx and kind in ("ip", "domain"):
        section = "domain" if kind == "domain" else "IPv6" if ":" in value else "IPv4"
        requests.append(
            _Request("otx", f"{_OTX}/{section}/{quoted}/general", {"X-OTX-API-KEY": otx}, _parse_otx)
        )
    return requests


# --- Verdicts ----------------------------------------------------------------------------------


def _verdict_from_score(score: float) -> str:
    if score >= config.VERDICT_MALICIOUS_THRESHOLD:
        return "malicious"
    if score >= config.VERDICT_SUSPICIOUS_THRESHOLD:
        return "suspicious"
    return "clean"


def combine_scores(scores: dict[str, float]) -> float:
    """One 0-100 score from the providers that answered.

    The worst reputation counts for three quarters, so that a provider which
    has simply never seen the IOC cannot average a confirmed detection away.
    OTX is context: it decides only when nobody else answered.
    """
    reputations = [score for provider, score in scores.items() if provider != "otx"]
    if not reputations:
        return max(scores.values(), default=0.0)
    return 0.75 * max(reputations) + 0.25 * sum(reputations) / len(reputations)


def _is_stale(updated: str | None) -> bool:
    """True when the provider's data is too old to say much about today."""
    when = parse_timestamp(updated)
    return bool(when and (datetime.now(timezone.utc) - when).days > config.INTEL_STALE_DAYS)


def _agreement(result: dict[str, Any]) -> str:
    """How many sources stand behind the verdict, such as "1 of 3 sources"."""
    sources = result["sources"].values()
    against = sum(1 for s in sources if s["status"] in ("malicious", "suspicious"))
    if result["verdict"] == "clean":
        against = sum(1 for s in sources if s["status"] == "clean")
    return f"{against} of {len(sources)} sources"


def _finalize(result: dict[str, Any], scores: dict[str, float]) -> dict[str, Any]:
    if not scores:
        result["note"] = (
            "All configured providers failed" if result.get("errors") else "No reputation API key configured"
        )
        return result
    score = combine_scores(scores)
    result["score"] = round(score, 1)
    result["verdict"] = _verdict_from_score(score)
    if result["type"].startswith("hash"):
        flagged = result.get("virustotal", {}).get("stats", {}).get("malicious", 0)
        result["verdict"] = (
            "malicious"
            if flagged >= config.HASH_MALICIOUS_VENDOR_COUNT
            else "suspicious"
            if flagged >= config.HASH_SUSPICIOUS_VENDOR_COUNT
            else "clean"
        )
    return result


# --- Lookup --------------------------------------------------------------------------------------


async def _fetch(client: httpx.AsyncClient, request: _Request) -> tuple[dict[str, Any] | None, str | None]:
    """Return (body, error). Error text never contains the URL or the key."""
    if time.monotonic() < _paused_until.get(request.provider, 0):
        return None, "paused after a quota or authentication error"
    network.check(request.url)
    try:
        response = await client.get(request.url, headers=request.headers, params=request.params)
        if response.status_code == 200:
            return response.json(), None
        if response.status_code in _BACKOFF_SECONDS:
            _paused_until[request.provider] = time.monotonic() + _BACKOFF_SECONDS[response.status_code]
        error = f"HTTP {response.status_code}"
    except (httpx.HTTPError, ValueError) as exc:
        error = type(exc).__name__
    logger.warning("%s lookup failed: %s", request.provider, error)
    return None, error


async def lookup(client: httpx.AsyncClient, kind: str, value: str) -> dict[str, Any]:
    """Reputation of one IOC; ``kind`` is ip, domain or hash."""
    value = value.strip()
    if kind != "ip" or is_ip(value):
        value = value.lower()
    result: dict[str, Any] = {"ioc": value, "type": kind, "providers_used": [], "verdict": "unknown"}
    if kind == "hash":
        hash_type = detect_hash_type(value)
        result["type"] = f"hash:{hash_type or 'unknown'}"
        if hash_type is None:
            return {**result, "note": "Value does not match md5/sha1/sha256 format"}
    elif kind == "ip" and not is_ip(value):
        return {**result, "note": "Value is not an IP address"}
    elif kind == "ip" and is_private_ip(value):
        return {**result, "verdict": "private/internal", "note": "Private address, not looked up"}
    elif kind == "domain" and is_internal_domain(value):
        return {**result, "verdict": "private/internal", "note": "Internal name, not looked up"}

    requests = _requests_for(kind, value)
    # A cached answer is only good for the set of providers it came from.
    providers = ",".join(request.provider for request in requests)
    cache_key = f"v3:{kind}:{value}:{providers}"
    if requests and (hit := get_cache().get(cache_key)) is not None:
        return {**hit, "cached": True}

    scores: dict[str, float] = {}
    result["sources"] = {}
    checked_at = now_iso()
    responses = await asyncio.gather(*(_fetch(client, request) for request in requests))
    for request, (body, error) in zip(requests, responses, strict=True):
        if body is not None:
            try:
                details, score = request.parse(body)
                result[request.provider] = details
                result["providers_used"].append(request.provider)
                updated = details.pop("data_updated", None)
                source = {"status": "no_information", "checked_at": checked_at, "data_updated": updated}
                if score is not None:
                    scores[request.provider] = score
                    source |= {"status": _verdict_from_score(score), "score": round(score, 1), "stale": _is_stale(updated)}
                result["sources"][request.provider] = source
                continue
            except (KeyError, TypeError, AttributeError):
                error = "unexpected response"
        if error == "HTTP 404":  # asked and answered: the provider does not know this IOC
            result["providers_used"].append(request.provider)
            result[request.provider] = {"note": "not found"}
            result["sources"][request.provider] = {"status": "no_information", "checked_at": checked_at}
            continue
        result.setdefault("errors", {})[request.provider] = error
        result["sources"][request.provider] = {"status": "failed", "checked_at": checked_at, "error": error}
    if result["providers_used"] and not scores:
        result["note"] = "Not known to the configured providers"
    else:
        _finalize(result, scores)
    result["agreement"] = _agreement(result)
    if result["providers_used"] and "errors" not in result:
        get_cache().set(cache_key, result, ttl_seconds=config.ENRICHMENT_CACHE_TTL_SECONDS)
    return result


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=config.HTTP_TIMEOUT_SECONDS)


def _lookup_sync(kind: str, value: str) -> dict[str, Any]:
    async def run() -> dict[str, Any]:
        async with _client() as client:
            return await lookup(client, kind, value)

    return asyncio.run(run())


def enrich_ip(ip: str) -> dict[str, Any]:
    return _lookup_sync("ip", ip)


def enrich_domain(domain: str) -> dict[str, Any]:
    return _lookup_sync("domain", domain)


def enrich_hash(file_hash: str) -> dict[str, Any]:
    return _lookup_sync("hash", file_hash)


def _alert_iocs(alert: dict[str, Any]) -> Iterator[tuple[str, str]]:
    iocs = alert.get("iocs")
    if iocs is None:
        iocs = extract_iocs(f"{alert.get('message') or ''}\n{alert.get('raw') or ''}")
    for ip in dict.fromkeys([alert.get("src_ip"), alert.get("dest_ip"), *iocs.get("ips", [])]):
        if ip:
            yield "ip", ip
    for domain in iocs.get("domains", []):
        yield "domain", domain
    for file_hash in iocs.get("hashes", []):
        yield "hash", file_hash


async def enrich_alerts_async(
    alerts: list[dict[str, Any]], concurrency: int | None = None
) -> list[dict[str, Any]]:
    """Return copies of the alerts with an ``enrichment`` mapping of IOC -> result."""
    wanted = [list(_alert_iocs(alert)) for alert in alerts]
    unique = list(dict.fromkeys(ioc for iocs in wanted for ioc in iocs))
    semaphore = asyncio.Semaphore(concurrency or config.ASYNC_ENRICHMENT_CONCURRENCY)

    async with _client() as client:

        async def bounded(kind: str, value: str) -> dict[str, Any]:
            async with semaphore:
                return await lookup(client, kind, value)

        results = await asyncio.gather(*(bounded(kind, value) for kind, value in unique))
    found = dict(zip(unique, results, strict=True))
    return [
        {**alert, "enrichment": {value: found[kind, value] for kind, value in iocs}}
        for alert, iocs in zip(alerts, wanted, strict=True)
    ]


def enrich_alerts(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return asyncio.run(enrich_alerts_async(alerts))


def enrich_alert(alert: dict[str, Any]) -> dict[str, Any]:
    return enrich_alerts([alert])[0]


def summarize_intel(enrichment: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Condense the per-IOC results of an alert into one verdict with its evidence."""
    by_verdict: dict[str, list[str]] = {}
    providers: set[str] = set()
    for ioc, result in enrichment.items():
        by_verdict.setdefault(result.get("verdict", "unknown"), []).append(ioc)
        providers.update(result.get("providers_used", []))
    failed = sorted({p for r in enrichment.values() for p, s in (r.get("sources") or {}).items() if s["status"] == "failed"})
    stale = [
        ioc
        for ioc, r in enrichment.items()
        if r.get("verdict") in ("malicious", "suspicious")
        and all(s.get("stale") for s in r.get("sources", {}).values() if s["status"] in ("malicious", "suspicious"))
        and r.get("sources")
    ]
    verdict = next((v for v in ("malicious", "suspicious", "clean") if v in by_verdict), "unknown")
    return {
        "verdict": verdict,
        "malicious": by_verdict.get("malicious", []),
        "suspicious": by_verdict.get("suspicious", []),
        "checked": sum(len(by_verdict.get(v, [])) for v in ("malicious", "suspicious", "clean")),
        "providers": sorted(providers),
        "failed_providers": failed,
        "stale": stale,
    }
