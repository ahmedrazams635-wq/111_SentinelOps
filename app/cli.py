"""Operational commands.

python -m app.cli init                 # roles and default rules
python -m app.cli create-admin EMAIL   # password from ADMIN_PASSWORD or a prompt
python -m app.cli seed-synthetic       # load labelled synthetic data
"""
import argparse
import getpass
import os
import sys

from pydantic import SecretStr, ValidationError
from sqlalchemy import select

from app.core import security
from app.core.config import get_settings
from app.core.logging import setup_logging
from app.db.session import session_factory
from app.models import ContextEntry, EventSource, User
from app.schemas.auth import UserCreate
from app.services import audit
from app.services.bootstrap import seed_reference_data
from app.services.ingestion import ingest
from synthetic.generator import CONTEXT, SOURCES, generate


def create_admin(db, email: str, name: str) -> None:
    password = os.environ.get("ADMIN_PASSWORD") or getpass.getpass("Password: ")
    try:
        data = UserCreate(email=email, full_name=name, role="security_admin", password=SecretStr(password))
    except ValidationError as exc:
        sys.exit("; ".join(e["msg"] for e in exc.errors()))
    if db.scalar(select(User.id).where(User.email == data.email.lower())):
        sys.exit("That user already exists")
    user = User(email=data.email.lower(), full_name=data.full_name, role=data.role,
                password_hash=security.hash_password(password))
    db.add(user)
    db.flush()
    audit.record(db, "user.created", "user", user.id, actor_label="cli", role=user.role)
    db.commit()
    print(f"Created Security Admin {user.email}")


def seed_synthetic(db, seed: int) -> None:
    if get_settings().environment == "production":
        sys.exit("Refusing to load synthetic data in production")
    seed_reference_data(db)
    for kind, key, attributes in CONTEXT:
        if not db.scalar(select(ContextEntry.id).where(ContextEntry.kind == kind, ContextEntry.key == key)):
            db.add(ContextEntry(kind=kind, key=key, attributes=attributes))
    db.commit()
    for name, events in generate(seed).items():
        source = db.scalar(select(EventSource).where(EventSource.name == name))
        if source is None:
            # The key is discarded; rotate it through the API to send more events.
            _, key_id, key_hash = security.new_api_key()
            source = EventSource(name=name, source_type=SOURCES[name], is_synthetic=True,
                                 description="SYNTHETIC test data", key_id=key_id, key_hash=key_hash)
            db.add(source)
            db.commit()
        size = get_settings().max_batch_size
        totals = [0, 0, 0]
        for i in range(0, len(events), size):
            r = ingest(db, source, events[i:i + size])
            totals = [totals[0] + r.accepted, totals[1] + r.duplicates, totals[2] + r.rejected]
        print(f"{name}: accepted={totals[0]} duplicates={totals[1]} rejected={totals[2]}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    admin = sub.add_parser("create-admin")
    admin.add_argument("email")
    admin.add_argument("--name", default="Security Administrator")
    seed = sub.add_parser("seed-synthetic")
    seed.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    setup_logging()
    with session_factory()() as db:
        if args.command == "init":
            print(f"Added {seed_reference_data(db)} rules")
        elif args.command == "create-admin":
            seed_reference_data(db)
            create_admin(db, args.email, args.name)
        else:
            seed_synthetic(db, args.seed)


if __name__ == "__main__":
    main()
