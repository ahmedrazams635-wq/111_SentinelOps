"""Check attack_catalog.json against a downloaded enterprise-attack.json.

Usage: python -m scripts.verify_attack_catalog path/to/enterprise-attack.json
"""
import json
import sys

from app.detection.mitre import catalog


def main(path: str) -> int:
    with open(path, encoding="utf-8") as fh:
        objects = json.load(fh)["objects"]
    live = {o["external_references"][0]["external_id"]: o for o in objects if o["type"] == "attack-pattern"}
    problems = []
    for tid, entry in catalog()["techniques"].items():
        o = live.get(tid)
        if o is None or o.get("revoked") or o.get("x_mitre_deprecated"):
            problems.append(f"{tid}: missing, revoked or deprecated")
        elif o["name"] != entry["name"]:
            problems.append(f"{tid}: name is now {o['name']!r}")
    print("\n".join(problems) or f"All {len(catalog()['techniques'])} techniques are current")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
