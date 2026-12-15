"""Regenerate reconpipe/data/attack.json from MITRE's official ATT&CK Enterprise STIX bundle.

Usage:
    python tools/update_attack_data.py path/to/enterprise-attack.json

Download the bundle from
https://github.com/mitre-attack/attack-stix-data/raw/master/enterprise-attack/enterprise-attack.json
Then run the tests: test_attack_mapping_ids_exist fails if a mapped technique was revoked.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "reconpipe" / "data" / "attack.json"


def ext_id(o: dict) -> str | None:
    return next((r["external_id"] for r in o.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), None)


def main(src: str) -> None:
    objs = json.loads(Path(src).read_text(encoding="utf-8"))["objects"]
    live = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    coll = next((o for o in objs if o["type"] == "x-mitre-collection"), {})
    tactics_by_ref = {o["id"]: o for o in live if o["type"] == "x-mitre-tactic"}
    matrix = next(o for o in live if o["type"] == "x-mitre-matrix")
    tactics = [{"id": ext_id(t), "shortname": t["x_mitre_shortname"], "name": t["name"]}
               for t in (tactics_by_ref[r] for r in matrix["tactic_refs"] if r in tactics_by_ref)]
    techniques = {}
    for o in live:
        if o["type"] != "attack-pattern" or not ext_id(o):
            continue
        tid = ext_id(o)
        techniques[tid] = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
        }
    data = {"attack_version": coll.get("x_mitre_version", "unknown"), "domain": "enterprise-attack",
            "tactics": tactics, "techniques": dict(sorted(techniques.items()))}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"Wrote {OUT}: ATT&CK v{data['attack_version']}, {len(tactics)} tactics, {len(techniques)} techniques")


if __name__ == "__main__":
    main(sys.argv[1])
