"""soc-agent mitre and soc-agent enrich: single lookups."""

from __future__ import annotations

from argparse import Namespace

from .. import enrichment, mitre
from ..iocs import detect_hash_type, is_ip, refang
from .common import EXIT_OK, InputError, console, print_json, safe


def cmd_mitre(args: Namespace) -> int:
    matches = mitre.map_technique(args.text)
    if args.stix_mitre:
        known = {m["technique_id"] for m in matches}
        matches += [m for m in mitre.map_technique_stix(args.text) or [] if m["technique_id"] not in known]
    if args.json:
        print_json(matches)
        return EXIT_OK
    if not matches:
        console.print("No MITRE ATT&CK technique matched.")
    for match in matches:
        console.print(f"[bold]{match['technique_id']}[/bold] {safe(match['technique'])}")
        console.print(f"  Tactics: {', '.join(match['tactics'])}")
        console.print(f"  https://attack.mitre.org/techniques/{match['technique_id'].replace('.', '/')}/")
    return EXIT_OK


def cmd_enrich(args: Namespace) -> int:
    value = refang(args.indicator).strip()
    kind = args.kind
    if kind == "auto":
        kind = "ip" if is_ip(value) else "hash" if detect_hash_type(value) else "domain"
    if kind == "ip" and not is_ip(value):
        raise InputError(f"Not an IP address: {value}")
    if kind == "hash" and not detect_hash_type(value):
        raise InputError(f"Not an MD5, SHA-1 or SHA-256 hash: {value}")
    if kind == "domain" and ("/" in value or " " in value or "." not in value):
        raise InputError(f"Not an IP address, domain or file hash: {value}")
    lookup = {"ip": enrichment.enrich_ip, "hash": enrichment.enrich_hash, "domain": enrichment.enrich_domain}
    print_json(lookup[kind](value))
    return EXIT_OK
