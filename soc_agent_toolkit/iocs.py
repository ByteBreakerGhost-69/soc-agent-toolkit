"""Extract indicators of compromise from text and decide which may leave the network."""

from __future__ import annotations

import ipaddress
import re

from . import config

_IPV4_RE = re.compile(
    r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\w|\.\d)"
)
_IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
_DOMAIN_RE = re.compile(
    r"(?<![@\w.\\/-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+([a-zA-Z]{2,24})(?![\w-]|\.\w)"
)
_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>|\\^`{}]+", re.IGNORECASE)
_HASH_RE = re.compile(r"(?<![a-fA-F0-9])(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})(?![a-fA-F0-9])")
_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}

# Outside a URL, "name.ext" is a domain only for a country code or one of these
# TLDs. Logs are full of file names and class names that look like domains.
_GENERIC_TLDS = frozenset(
    ["com", "net", "org", "info", "biz", "edu", "gov", "mil", "int", "arpa", "pro", "xyz", "top", "site", "online", "club", "shop", "store", "app", "dev", "cloud", "tech", "live", "life", "world", "today", "space", "website", "fun", "icu", "vip", "work", "click", "link", "buzz", "cyou", "cfd", "sbs", "rest", "bar", "monster", "quest", "beauty", "hair", "skin", "makeup", "boats", "autos", "homes", "loan", "win", "bid", "download", "stream", "racing", "review", "trade", "date", "party", "science", "gdn", "men", "faith", "accountant", "cricket", "agency", "digital", "email", "network", "solutions", "services", "support", "systems", "center", "company", "group", "media", "news", "social", "blog", "page", "host", "hosting", "press", "global", "international", "finance", "bank", "money", "market", "capital", "credit", "cash", "fund", "exchange", "trading", "onion", "lol", "uno", "one", "ltd", "llc", "inc", "studio", "design", "art", "games", "game", "video", "music", "run", "zone", "guru", "expert", "codes", "tools", "software", "security", "academy", "education", "school", "health", "care", "clinic", "legal", "energy", "travel", "tours", "holiday", "hotel", "example"]
)
# Country codes that are also script or file extensions.
_AMBIGUOUS_CCTLDS = frozenset(["sh", "pl", "py", "rs", "md", "ps", "so", "cc", "mm", "ml", "in", "ax", "ac", "db", "do", "cs"]) - {"in", "ac", "cc", "ml", "do"}


def refang(text: str) -> str:
    """Undo common defanging: hxxp://evil[.]com -> http://evil.com."""
    text = re.sub(r"\bhxxp", "http", text, flags=re.IGNORECASE)
    return re.sub(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", ".", text, flags=re.IGNORECASE).replace("[:]", ":")


def defang(value: str) -> str:
    """Make an indicator safe to paste into a ticket: evil.com -> evil[.]com."""
    value = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
    return value.replace(".", "[.]")


def detect_hash_type(value: str) -> str | None:
    value = value.strip()
    return _HASH_TYPES.get(len(value)) if re.fullmatch(r"[a-fA-F0-9]+", value) else None


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
)


def is_private_ip(ip: str) -> bool:
    """True for addresses that have no meaning outside the local network."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped:
        address = mapped
    return (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or str(address) == "255.255.255.255"
        or any(address in net for net in _INTERNAL_NETWORKS if net.version == address.version)
    )


def is_internal_domain(domain: str) -> bool:
    """True for names under an internal suffix, which must not reach external providers."""
    domain = domain.lower().rstrip(".")
    return "." not in domain or any(
        domain == suffix or domain.endswith("." + suffix) for suffix in config.INTERNAL_DOMAIN_SUFFIXES
    )


def _is_domain(value: str, tld: str) -> bool:
    tld = tld.lower()
    if tld in _GENERIC_TLDS or tld in config.INTERNAL_DOMAIN_SUFFIXES:
        return True
    if len(tld) != 2:
        return False
    return tld not in _AMBIGUOUS_CCTLDS or value.count(".") > 1


def extract_iocs(text: str) -> dict[str, list[str]]:
    """Return unique IPs, domains, URLs and hashes, in order of appearance."""
    text = refang(text or "")
    ips = dict.fromkeys(_IPV4_RE.findall(text))
    for candidate in _IPV6_RE.findall(text):
        # "10:15:30" and MAC addresses do not parse as IPv6; "::" alone is noise.
        if len(candidate) > 4 and is_ip(candidate):
            ips[candidate.lower()] = None

    urls = dict.fromkeys(url.rstrip(".,;:)]") for url in _URL_RE.findall(text))
    domains: dict[str, None] = {}
    for url in urls:
        host = re.sub(r"^https?://(?:[^/@]*@)?", "", url, flags=re.IGNORECASE)
        host = re.split(r"[/:?#]", host, maxsplit=1)[0].lower()
        if "." in host and not is_ip(host):
            domains[host] = None
    for match in _DOMAIN_RE.finditer(_URL_RE.sub(" ", text)):
        value = match.group(0).lower()
        if _is_domain(value, match.group(1)):
            domains[value] = None

    hashes = dict.fromkeys(value.lower() for value in _HASH_RE.findall(text))
    return {"ips": list(ips), "domains": list(domains), "urls": list(urls), "hashes": list(hashes)}


def merge_iocs(*groups: dict[str, list[str]]) -> dict[str, list[str]]:
    """Union several extract_iocs() results without reordering."""
    return {
        kind: list(dict.fromkeys(value for group in groups for value in group.get(kind, [])))
        for kind in ("ips", "domains", "urls", "hashes")
    }
