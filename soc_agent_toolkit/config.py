"""Every tunable in one place. Each value can be overridden with an environment variable."""

from __future__ import annotations

import os
from pathlib import Path

from . import settings


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _data_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return Path(base) / "soc-agent-toolkit"


def _cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return Path(base) / "soc-agent-toolkit"


# --- AI ----------------------------------------------------------------------
# Used when neither SOC_TOOLKIT_MODEL nor the saved settings name a model.
DEFAULT_CLAUDE_MODEL = "claude-sonnet-4-6"
# Replace host names, accounts, internal addresses and secrets before text goes to a remote AI.
AI_REDACT = os.environ.get("SOC_AI_REDACT", "1").lower() not in ("0", "false", "no")
AI_TIMEOUT_SECONDS = _env_int("SOC_AI_TIMEOUT", 300)
AGENT_MAX_TURNS = _env_int("SOC_AGENT_MAX_TURNS", 12)

# --- Threat-intelligence verdicts (0-100 malice score) -----------------------
# Each VirusTotal engine that flags an IOC is worth this many points.
VT_MALICIOUS_VOTE_WEIGHT = _env_int("SOC_VT_VOTE_WEIGHT", 20)
# OTX pulses say "somebody mentioned this", not "this is bad": popular benign
# services appear in many pulses. OTX alone can therefore never exceed the cap.
OTX_PULSE_WEIGHT = _env_int("SOC_OTX_PULSE_WEIGHT", 10)
OTX_SCORE_CAP = _env_int("SOC_OTX_SCORE_CAP", 30)
VERDICT_MALICIOUS_THRESHOLD = _env_int("SOC_VERDICT_MALICIOUS_THRESHOLD", 50)
VERDICT_SUSPICIOUS_THRESHOLD = _env_int("SOC_VERDICT_SUSPICIOUS_THRESHOLD", 20)
HASH_MALICIOUS_VENDOR_COUNT = _env_int("SOC_HASH_MALICIOUS_VENDORS", 3)
HASH_SUSPICIOUS_VENDOR_COUNT = _env_int("SOC_HASH_SUSPICIOUS_VENDORS", 1)

# --- Priority score: maximum points per factor (see scoring.py) --------------
SCORE_SEVERITY_MAX = _env_int("SOC_SCORE_SEVERITY_MAX", 50)
SCORE_TECHNIQUE_MAX = _env_int("SOC_SCORE_TECHNIQUE_MAX", 20)
SCORE_INTEL_MAX = _env_int("SOC_SCORE_INTEL_MAX", 20)
SCORE_SIGMA_MAX = _env_int("SOC_SCORE_SIGMA_MAX", 15)
SCORE_REPEAT_MAX = _env_int("SOC_SCORE_REPEAT_MAX", 10)
SCORE_ASSET_MAX = _env_int("SOC_SCORE_ASSET_MAX", 25)

TIER_P1_THRESHOLD = _env_int("SOC_TIER_P1", 75)
TIER_P2_THRESHOLD = _env_int("SOC_TIER_P2", 50)
TIER_P3_THRESHOLD = _env_int("SOC_TIER_P3", 25)

# --- Deduplication and correlation -------------------------------------------
DEDUP_TIME_WINDOW_MINUTES = _env_int("SOC_DEDUP_WINDOW_MINUTES", 60)
DEDUP_FUZZY_SIGNATURE_THRESHOLD = _env_float("SOC_DEDUP_FUZZY_THRESHOLD", 0.90)
# This many failed logins in one group are a brute force; against this many
# different accounts, a password spray.
BRUTE_FORCE_THRESHOLD = _env_int("SOC_BRUTE_FORCE_THRESHOLD", 5)
SPRAY_USER_THRESHOLD = _env_int("SOC_SPRAY_USER_THRESHOLD", 5)
# Alerts that share a host, account or IOC join one incident when they are at
# most this far apart.
CORRELATION_WINDOW_MINUTES = _env_int("SOC_CORRELATION_WINDOW_MINUTES", 240)
# Clocks of different systems may differ by this much; closer events have no provable order.
CLOCK_SKEW_SECONDS = _env_int("SOC_CLOCK_SKEW_SECONDS", 2)

# --- Enrichment I/O ----------------------------------------------------------
ENRICHMENT_CACHE_TTL_SECONDS = _env_int("SOC_ENRICHMENT_CACHE_TTL", 24 * 3600)
ENRICHMENT_CACHE_PATH = os.environ.get("SOC_ENRICHMENT_CACHE_PATH", str(_cache_dir() / "enrichment.db"))
CACHE_BACKEND = os.environ.get("SOC_CACHE_BACKEND", "sqlite")  # sqlite | memory
REDIS_URL = os.environ.get("SOC_REDIS_URL")
ASYNC_ENRICHMENT_CONCURRENCY = _env_int("SOC_ASYNC_CONCURRENCY", 10)
HTTP_TIMEOUT_SECONDS = _env_int("SOC_HTTP_TIMEOUT", 10)
# Provider data older than this is marked as stale.
INTEL_STALE_DAYS = _env_int("SOC_INTEL_STALE_DAYS", 180)
# Domains under these suffixes are never sent to external providers.
INTERNAL_DOMAIN_SUFFIXES = tuple(
    s.strip().lower().lstrip(".")
    for s in os.environ.get(
        "SOC_INTERNAL_DOMAINS", "local,localdomain,localhost,internal,intranet,lan,corp,home,arpa,test,invalid"
    ).split(",")
    if s.strip()
)

# --- MITRE ATT&CK dataset (only downloaded for --stix-mitre) -------------------
MITRE_STIX_URL = os.environ.get(
    "SOC_MITRE_STIX_URL",
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
)
MITRE_CACHE_PATH = os.environ.get("SOC_MITRE_CACHE_PATH", str(_cache_dir() / "mitre.json"))
MITRE_CACHE_TTL_SECONDS = _env_int("SOC_MITRE_CACHE_TTL", 7 * 24 * 3600)

# --- Cases and notifications ---------------------------------------------------
CASES_DB_PATH = os.environ.get("SOC_CASES_DB", str(_data_dir() / "cases.db"))

THREAT_INTEL = ("virustotal", "abuseipdb", "otx")


def configured_integrations() -> dict[str, bool]:
    """Which services have an API key, read at call time."""
    return {name: bool(settings.api_key(name)) for name in settings.KEY_VARS}


def as_dict() -> dict[str, object]:
    """All tunables as lower-case JSON-friendly keys, without credentials."""
    hidden = {"REDIS_URL"}
    return {
        name.lower(): list(value) if isinstance(value, tuple) else value
        for name, value in sorted(globals().items())
        if name.isupper() and name not in hidden
    }
