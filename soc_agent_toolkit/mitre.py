"""Map alerts to MITRE ATT&CK techniques.

Evidence, strongest first:
  1. technique IDs named by the sensor or written in the text,
  2. curated patterns for signatures, command lines and Windows event IDs,
  3. optionally (``use_stix=True``) full technique names from the ATT&CK dataset.

Names and tactics always come from the bundled ATT&CK catalog
(data/attack_techniques.json). IDs that ATT&CK has revoked are translated to
their successors, because most detection content in the wild still uses them.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Iterable
from functools import lru_cache
from importlib import resources
from typing import Any

import requests

from . import config, network
from .logging_setup import get_logger

logger = get_logger(__name__)


@lru_cache(maxsize=1)
def _catalog() -> dict[str, Any]:
    path = resources.files(__package__).joinpath("data/attack_techniques.json")
    return json.loads(path.read_text(encoding="utf-8"))


def attack_version() -> str:
    return _catalog()["attack_version"]


def tactic_order() -> list[str]:
    """ATT&CK Enterprise tactics in matrix order."""
    return list(_catalog()["tactic_order"])


def technique(technique_id: str) -> dict[str, Any] | None:
    """Look up a technique, following revoked IDs. None when the ID does not exist."""
    catalog = _catalog()
    tid = technique_id.strip().upper()
    tid = catalog["revoked"].get(tid, tid)
    entry = catalog["techniques"].get(tid)
    if entry is None:
        return None
    return {
        "technique_id": tid,
        "technique": entry["name"],
        "tactic": entry["tactics"][0] if entry["tactics"] else "Unknown",
        "tactics": list(entry["tactics"]),
    }


# Regular expressions are matched case-insensitively against signature, message
# and command line. Put the most specific technique first within a topic.
_PATTERNS: list[tuple[str, str]] = [
    # Initial access
    ("T1566.001", r"malicious attachment|phishing attachment|macro[- ]enabled (?:document|attachment)"),
    ("T1566.002", r"suspicious email link|phishing (?:link|url)"),
    ("T1566", r"\bphish(?:ing)?\b|business email compromise"),
    ("T1190", r"exploit(?:ation)? (?:of )?public[- ]facing|\bcve-\d{4}-\d{4,}|\brce\b|remote code execution"
              r"|\bsql(?: ?injection|i)\b|log4shell|\$\{jndi:|union(?:\s+all)?\s+select|(?:\.\./){2,}|path traversal"),
    ("T1078", r"impossible travel|geo[- ]?anomal\w+ (?:login|sign)|atypical travel|unfamiliar sign-in|stolen credentials"),
    # Execution
    ("T1059.001", r"\b(?:powershell|pwsh)(?:\.exe)?\b.*(?:\s-e(?:nc?|ncodedcommand)?\s|encoded|-w\w*\s+hidden|downloadstring"
                  r"|\biex\b|frombase64string|bypass)|encoded ?(?:powershell|command)|(?:suspicious|malicious) powershell"),
    ("T1059.004", r"reverse shell|/dev/tcp/|\b(?:bash|sh) -i\b|\bnc(?:at)?\b.*\s-e\s"),
    ("T1047", r"\bwmic(?:\.exe)?\b.*process\s+call\s+create|wmiexec"),
    ("T1204.002", r"malware (?:detected|found)|\btrojan\b|malicious file (?:executed|opened)"),
    # Persistence and privilege escalation
    ("T1053.005", r"\bschtasks\b|scheduled task"),
    ("T1053.003", r"cron ?(?:job|tab).*(?:added|created|modified)|crontab -[er]"),
    ("T1136", r"(?:user )?account created|new (?:admin|local) (?:account|user)|\bnet1?(?:\.exe)?\s+user\s+\S+.*?/add"),
    ("T1098", r"added to (?:\w+ )*(?:administrators|admin group|security group)|localgroup\s+administrators\s+\S+.*?/add"),
    ("T1543.003", r"new service installed|service installed|\bsc(?:\.exe)?\s+create\b"),
    ("T1547.001", r"currentversion\\run(?:once)?\b|run key|startup folder"),
    ("T1505.003", r"\bweb ?shell\b|china ?chopper|\bc99\.php"),
    ("T1548.002", r"\buac bypass|bypass user account control"),
    ("T1548.003", r"not in sudoers|sudo violation|cve-2021-3156"),
    ("T1068", r"privilege escalation|local privilege|\blpe\b|printnightmare|dirty ?(?:cow|pipe)"),
    ("T1055", r"process injection|remote thread|process hollowing|dll injection|process tampering"),
    # Defense impairment and stealth
    ("T1685.005", r"(?:audit|event|security) logs? (?:was |were )?cleared|\bwevtutil\b.*\bcl\b|clear-eventlog"),
    ("T1685", r"(?:disabl\w+|tamper\w*|stop\w*|kill\w*) (?:windows )?(?:defender|antivirus|edr|av\b)|amsi bypass|edr kill"
              r"|disablerealtimemonitoring|defender disabled|sc(?:\.exe)? stop (?:windefend|sense)"),
    ("T1686", r"firewall (?:was )?disabled|advfirewall\s+set\s+\w+\s+state\s+off|iptables\s+-F"),
    ("T1218.011", r"\brundll32(?:\.exe)?\b.*(?:javascript:|http|comsvcs)"),
    ("T1218.010", r"\bregsvr32(?:\.exe)?\b.*(?:/i:|scrobj)"),
    ("T1218.005", r"\bmshta(?:\.exe)?\b.*(?:http|vbscript|javascript)"),
    ("T1140", r"\bcertutil(?:\.exe)?\b.*-decode"),
    # Credential access
    ("T1110.003", r"password spray"),
    ("T1110.004", r"credential stuffing"),
    ("T1110", r"brute[- ]?forc\w*|multiple failed (?:\w+ ){0,2}log[io]n|(?:excessive|repeated) (?:login|logon|auth\w*) failures"),
    ("T1003.001", r"mimikatz|\blsass\b.*(?:dump|access|memory|read)|(?:dump|access)\w*.*\blsass\b|sekurlsa|comsvcs\.dll.*minidump"),
    ("T1003.003", r"\bntds\.dit\b|ntdsutil"),
    ("T1003.006", r"\bdcsync\b"),
    ("T1003", r"credential dump\w*|\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)|secretsdump"),
    ("T1558.003", r"kerberoast"),
    ("T1558.004", r"as-?rep roast"),
    ("T1558.001", r"golden ticket"),
    ("T1621", r"mfa (?:fatigue|bombing|push spam)|multiple mfa (?:prompts|denials)"),
    ("T1557.001", r"\bresponder\b.*(?:llmnr|nbt-?ns)|llmnr poisoning|(?:ntlm|smb) relay"),
    # Discovery and lateral movement
    ("T1046", r"port ?scan|\bnmap\b|\bmasscan\b|network (?:service )?scan|vulnerability scan"),
    ("T1087", r"bloodhound|sharphound|account enumeration|user enumeration|\bnet1?(?:\.exe)?\s+(?:user|group)\s.*/domain"),
    ("T1550.002", r"pass[- ]the[- ]hash"),
    ("T1021.002", r"\bpsexe\w*|\badmin\$|lateral movement.*smb"),
    ("T1021.001", r"lateral movement.*rdp|suspicious rdp|rdp (?:session )?hijack"),
    ("T1021", r"lateral movement|remote service creation"),
    # Collection, command and control, exfiltration
    ("T1074", r"data staged|data staging"),
    ("T1560.001", r"archive (?:created|collected)|\brar(?:\.exe)?\s+a\s|\b7z(?:\.exe)?\s+a\s|rar of exfil"),
    ("T1071.004", r"dns (?:tunnel\w*|exfil\w*|c2)|iodine|dnscat"),
    ("T1071", r"\b(?:c2|c&c|cobalt ?strike|sliver|meterpreter)\b|command[- ]and[- ]control|\bbeacon(?:ing|s)?\b"),
    ("T1090.003", r"\btor (?:exit|node|traffic|network|connection)"),
    ("T1105", r"\bcertutil(?:\.exe)?\b.*(?:urlcache|http)|\bbitsadmin\b.*/transfer|\b(?:curl|wget)\b.*\|\s*(?:ba)?sh\b"),
    ("T1567", r"exfil\w*.*(?:mega|dropbox|google drive|cloud storage|rclone)|\brclone\b"),
    ("T1041", r"exfiltrat\w+|data transfer to external|large outbound (?:upload|transfer)|unusual outbound data"),
    # Impact
    ("T1490", r"\bvssadmin\b.*(?:delete|resize)|shadow ?cop(?:y|ies).*delet\w*|delet\w*.*shadow ?cop(?:y|ies)"
              r"|wmic.*shadowcopy\s+delete|bcdedit.*recoveryenabled\s+no|wbadmin\s+delete"),
    ("T1486", r"ransomware|ransom note|files? (?:were |being )?encrypted|mass file encryption"),
    ("T1485", r"\bwiper\b|mass (?:file )?deletion|data destruction"),
    ("T1496", r"crypto ?min(?:er|ing)|coin ?miner|\bxmrig\b|stratum\+tcp"),
    ("T1498", r"\bd?dos attack|denial of service|syn flood|udp flood"),
]  # fmt: skip
# Matching cost grows faster than the text for some patterns. This bound keeps a
# single oversized log line from stalling the analysis.
MAX_TEXT = 8_000

_COMPILED = [(tid, re.compile(pattern, re.IGNORECASE)) for tid, pattern in _PATTERNS]

# A generic match says nothing new next to a more specific cousin. (Next to one
# of its own sub-techniques it never does; merge_techniques handles that.)
_REDUNDANT_WITH = {"T1041": ("T1567", "T1071.004")}

_WINDOWS_EVENT_TECHNIQUES = {
    ("windows", "1102"): "T1685.005",
    ("windows", "4697"): "T1543.003",
    ("windows", "4698"): "T1053.005",
    ("windows", "4719"): "T1685.001",
    ("windows", "4720"): "T1136",
    ("windows", "4728"): "T1098",
    ("windows", "4732"): "T1098",
    ("windows", "4756"): "T1098",
    ("windows", "7045"): "T1543.003",
    ("sysmon", "8"): "T1055",
    ("sysmon", "21"): "T1546.003",
    ("sysmon", "25"): "T1055",
}

_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)

# How a technique was recognized -> (confidence, was the behaviour itself observed?).
# "Inferred" means that somebody's words suggest it: a product's alert title, or
# worse, any text that mentions it.
EVIDENCE_SOURCES: dict[str, tuple[str, bool]] = {
    "sensor": ("high", True),  # the product that raised the alert named the technique
    "sigma_rule": ("high", True),
    "event_id": ("high", True),
    "login_pattern": ("high", True),
    "command_line": ("high", True),
    "signature_text": ("medium", False),
    "message_text": ("low", False),
    "technique_id_in_text": ("low", False),
    "stix_name": ("low", False),
}
CONFIDENCE_ORDER = ("low", "medium", "high")


def with_evidence(entry: dict[str, Any], source: str, reason: str) -> dict[str, Any]:
    """Attach one piece of evidence to a technique from the catalog."""
    confidence, observed = EVIDENCE_SOURCES[source]
    evidence = {"source": source, "confidence": confidence, "reason": reason}
    return {**entry, "confidence": confidence, "basis": "observed" if observed else "inferred", "evidence": [evidence]}


def merge_techniques(techniques: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Unite entries for the same technique; the strongest evidence decides its confidence."""
    merged: dict[str, dict[str, Any]] = {}
    for entry in techniques:
        known = merged.get(entry["technique_id"])
        if known is None:
            merged[entry["technique_id"]] = {**entry, "evidence": list(entry.get("evidence") or [])}
            continue
        known["evidence"] += [e for e in entry.get("evidence") or [] if e not in known["evidence"]]
        known["confidence"] = max(
            known.get("confidence", "low"), entry.get("confidence", "low"), key=CONFIDENCE_ORDER.index
        )
        if entry.get("basis") == "observed":
            known["basis"] = "observed"
    # A generic technique says nothing new next to its own sub-technique, unless it is better proven.
    for tid in list(merged):
        specific = (f"{tid}.", *_REDUNDANT_WITH.get(tid, ()))
        rank = CONFIDENCE_ORDER.index(merged[tid].get("confidence", "low"))
        if any(
            other.startswith(specific) and CONFIDENCE_ORDER.index(e.get("confidence", "low")) >= rank
            for other, e in merged.items()
        ):
            del merged[tid]
    return list(merged.values())


def _match_text(text: str, source: str, where: str) -> list[dict[str, Any]]:
    found = []
    text = text[:MAX_TEXT]
    for tid, pattern in _COMPILED:
        match = pattern.search(text)
        entry = technique(tid) if match else None
        if match and entry:
            words = " ".join(match.group(0).split())[:80]
            found.append(with_evidence(entry, source, f'{where} contains "{words}"'))
    for tid in dict.fromkeys(m.upper() for m in _ID_RE.findall(text)):
        entry = technique(tid)
        if entry:
            found.append(with_evidence(entry, "technique_id_in_text", f"{where} mentions {tid}"))
    return found


def map_technique(text: str) -> list[dict[str, Any]]:
    """Techniques that free text suggests."""
    return merge_techniques(_match_text(text or "", "signature_text", "text"))


def map_alert(alert: dict[str, Any], use_stix: bool = False) -> list[dict[str, Any]]:
    """Techniques of a normalized alert, each with the evidence for it."""
    found: list[dict[str, Any]] = []

    def add(tid: str, source: str, reason: str) -> None:
        entry = technique(tid)
        if entry:
            found.append(with_evidence(entry, source, reason))

    for hint in alert.get("technique_hints") or []:
        add(str(hint), "sensor", f"named by {alert.get('source') or 'the sensor'}")
    for hit in alert.get("sigma") or []:
        for tid in hit.get("techniques") or []:
            add(tid, "sigma_rule", f"rule: {hit['title']}")
    event_id = str(alert.get("event_id"))
    event_technique = _WINDOWS_EVENT_TECHNIQUES.get((alert.get("format", ""), event_id))
    if event_technique:
        add(event_technique, "event_id", f"{alert['format']} event {event_id}")

    command = str(alert.get("command_line") or "")
    signature = str(alert.get("signature") or "")
    message = str(alert.get("message") or "")
    found += _match_text(command, "command_line", "command line")
    if not alert.get("original_signature"):  # otherwise it is the title of a Sigma rule, counted above
        found += _match_text(signature, "signature_text", "signature")
    if message and message != signature and not (command and command in message):
        found += _match_text(message, "message_text", "message")
    if use_stix:
        for entry in map_technique_stix(f"{signature}\n{message}") or []:
            found.append(with_evidence(entry, "stix_name", "text contains the name of the technique"))
    return merge_techniques(found)


def enrich_alert_with_mitre(alert: dict[str, Any], use_stix: bool = False) -> dict[str, Any]:
    """Return a copy of the alert with a ``mitre`` list."""
    return {**alert, "mitre": map_alert(alert, use_stix=use_stix)}


# --- Optional: match against the names in the full ATT&CK dataset ----------------

_STIX_NAMES: list[tuple[re.Pattern[str], str]] | None = None


def _download_stix_bundle() -> dict[str, Any] | None:
    url = config.MITRE_STIX_URL
    if not url.startswith("https://"):
        logger.error("MITRE STIX URL must use HTTPS")
        return None
    network.check(url)
    logger.info("Downloading the ATT&CK dataset (about 50 MB, cached in %s)", config.MITRE_CACHE_PATH)
    try:
        response = requests.get(url, timeout=60)
        response.raise_for_status()
        bundle = response.json()
        os.makedirs(os.path.dirname(config.MITRE_CACHE_PATH) or ".", exist_ok=True)
        temporary = f"{config.MITRE_CACHE_PATH}.tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump({"fetched_at": time.time(), "bundle": bundle}, handle)
        os.replace(temporary, config.MITRE_CACHE_PATH)
        return bundle
    except (requests.RequestException, ValueError, OSError) as exc:
        logger.error("Could not download the ATT&CK dataset: %s", exc)
        return None


def _load_stix_bundle() -> dict[str, Any] | None:
    """The cached dataset, refreshed when it is old. Offline, an old one is better than none."""
    offline = network.is_offline()
    try:
        with open(config.MITRE_CACHE_PATH, encoding="utf-8") as handle:
            cached = json.load(handle)
        age = time.time() - cached["fetched_at"]
        if age < config.MITRE_CACHE_TTL_SECONDS or offline:
            if age >= config.MITRE_CACHE_TTL_SECONDS:
                logger.warning("Offline mode: using an ATT&CK dataset that is %d days old", age / 86400)
            return cached["bundle"]
    except FileNotFoundError:
        pass
    except (OSError, ValueError, KeyError) as exc:
        logger.warning("ATT&CK cache unreadable: %s", exc)
    if offline:
        logger.warning("Offline mode: no local ATT&CK dataset, --stix-mitre has no effect in this run")
        return None
    return _download_stix_bundle()


def map_technique_stix(text: str) -> list[dict[str, Any]] | None:
    """Match full technique names from the current ATT&CK dataset.

    None means the dataset is unavailable, as opposed to an empty result.
    Single-word names ("Python", "Services") are too ambiguous and are skipped.
    """
    global _STIX_NAMES
    if _STIX_NAMES is None:
        bundle = _load_stix_bundle()
        if bundle is None:
            return None
        _STIX_NAMES = []
        for obj in bundle.get("objects", []):
            if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            tid = next(
                (r["external_id"] for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
                None,
            )
            name = obj.get("name", "")
            if tid and " " in name:
                _STIX_NAMES.append((re.compile(rf"\b{re.escape(name)}\b", re.IGNORECASE), tid))
    found = [technique(tid) for pattern, tid in _STIX_NAMES if pattern.search((text or "")[:MAX_TEXT])]
    return [entry for entry in found if entry]
