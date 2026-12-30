"""Build the bundled ATT&CK technique catalog from the official STIX dataset.

Usage: python scripts/build_attack_catalog.py enterprise-attack.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

OUTPUT = Path(__file__).resolve().parents[1] / "soc_agent_toolkit" / "data" / "attack_techniques.json"


def main(source: str) -> None:
    bundle = json.loads(Path(source).read_text(encoding="utf-8"))
    objects = bundle["objects"]
    tactic_names = {
        o["x_mitre_shortname"]: o["name"]
        for o in objects
        if o["type"] == "x-mitre-tactic" and not o.get("x_mitre_deprecated")
    }
    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix")
    by_ref = {o["id"]: o["name"] for o in objects if o["type"] == "x-mitre-tactic"}
    version = next((o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection"), "unknown")

    techniques: dict[str, dict] = {}
    for obj in objects:
        if obj["type"] != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        tid = next(r["external_id"] for r in obj["external_references"] if r["source_name"] == "mitre-attack")
        techniques[tid] = {
            "name": obj["name"],
            "tactics": [
                tactic_names[p["phase_name"]]
                for p in obj.get("kill_chain_phases", [])
                if p["kill_chain_name"] == "mitre-attack"
            ],
        }

    # Detection content in the wild still uses revoked IDs, so keep old -> new.
    ids = {
        o["id"]: next(r["external_id"] for r in o["external_references"] if r["source_name"] == "mitre-attack")
        for o in objects
        if o["type"] == "attack-pattern"
    }
    successor = {
        ids[o["source_ref"]]: ids[o["target_ref"]]
        for o in objects
        if o["type"] == "relationship" and o["relationship_type"] == "revoked-by" and o["source_ref"] in ids
    }
    revoked = {}
    for old in successor:
        new = old
        while new not in techniques and new in successor:
            new = successor[new]
        if new in techniques and old not in techniques:
            revoked[old] = new

    catalog = {
        "attribution": "© The MITRE Corporation. Reproduced and distributed with the permission of The MITRE Corporation.",
        "attack_version": version,
        "tactic_order": [by_ref[ref] for ref in matrix["tactic_refs"]],
        "revoked": dict(sorted(revoked.items())),
        "techniques": dict(sorted(techniques.items())),
    }
    lines = json.dumps(catalog, ensure_ascii=False, separators=(",", ":")).replace('"},"T', '"},\n"T').replace(']},"T', ']},\n"T')
    OUTPUT.write_text(lines + "\n", encoding="utf-8")
    print(f"ATT&CK {version}: {len(techniques)} techniques -> {OUTPUT}")


if __name__ == "__main__":
    main(sys.argv[1])
