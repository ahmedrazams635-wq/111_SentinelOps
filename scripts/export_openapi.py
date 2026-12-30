"""Write docs/openapi.json (the API contract for the frontend).

Usage: python -m scripts.export_openapi
"""
import json
from pathlib import Path

from app.main import create_app

path = Path("docs/openapi.json")
path.parent.mkdir(exist_ok=True)
path.write_text(json.dumps(create_app().openapi(), indent=1), encoding="utf-8")
print(f"Wrote {path}")
