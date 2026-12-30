"""Create .env with random secrets. Never overwrites an existing file.

Usage: python scripts/init_env.py
"""
import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
target = root / ".env"
if target.exists():
    raise SystemExit(".env already exists; not touching it")
text = (root / ".env.example").read_text(encoding="utf-8")
for name in ("JWT_SECRET", "POSTGRES_PASSWORD", "REDIS_PASSWORD"):
    text = text.replace(f"{name}=\n", f"{name}={secrets.token_hex(32)}\n")
target.write_text(text, encoding="utf-8")
print(f"Wrote {target}")
