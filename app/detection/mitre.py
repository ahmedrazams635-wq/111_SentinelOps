"""ATT&CK catalog lookup. The catalog is extracted from MITRE's STIX data."""
import json
from functools import lru_cache
from pathlib import Path

CATALOG_PATH = Path(__file__).with_name("attack_catalog.json")


@lru_cache
def catalog() -> dict:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def resolve(mappings: list[dict]) -> list[dict]:
    """[{technique_id, rationale}] -> full records. Unknown ids raise ValueError."""
    out = []
    for m in mappings:
        tech = catalog()["techniques"].get(m["technique_id"])
        if tech is None:
            raise ValueError(f"Unknown technique id {m['technique_id']}; add it to attack_catalog.json")
        out.append({"technique_id": m["technique_id"], "technique": tech["name"], "url": tech["url"],
                    "tactics": tech["tactics"], "rationale": m["rationale"],
                    "attack_version": catalog()["attack_version"]})
    return out
