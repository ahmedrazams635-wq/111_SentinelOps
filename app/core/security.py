"""Password hashing, JWTs and event-source API keys."""
import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError

from app.core.config import get_settings

_hasher = PasswordHasher()  # Argon2id
# Verified against when the account does not exist, to keep login timing uniform.
DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(24))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (Argon2Error, InvalidHashError):
        return False


def create_token(kind: str, user_id: uuid.UUID, session_id: uuid.UUID, jti: str | None = None) -> str:
    s = get_settings()
    now = datetime.now(UTC)
    life = timedelta(minutes=s.access_token_minutes) if kind == "access" else timedelta(days=s.refresh_token_days)
    claims = {"sub": str(user_id), "sid": str(session_id), "typ": kind, "iat": now, "exp": now + life,
              "jti": jti or uuid.uuid4().hex, "iss": "sentinelops"}
    return jwt.encode(claims, s.jwt_secret.get_secret_value(), algorithm=s.jwt_algorithm)


def decode_token(token: str, kind: str) -> dict:
    """Raises jwt.PyJWTError on any invalid, expired or wrong-type token."""
    s = get_settings()
    claims = jwt.decode(token, s.jwt_secret.get_secret_value(), algorithms=[s.jwt_algorithm],
                        issuer="sentinelops", options={"require": ["sub", "sid", "exp", "typ", "jti"]})
    if claims["typ"] != kind:
        raise jwt.InvalidTokenError("wrong token type")
    return claims


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_api_key() -> tuple[str, str, str]:
    """Returns (full key shown once, public key id, secret hash)."""
    key_id = secrets.token_hex(8)
    secret = secrets.token_urlsafe(32)
    return f"sok_{key_id}.{secret}", key_id, sha256(secret)


def split_api_key(raw: str) -> tuple[str, str] | None:
    if not raw.startswith("sok_") or "." not in raw:
        return None
    key_id, secret = raw[4:].split(".", 1)
    return key_id, secret


def hashes_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)
