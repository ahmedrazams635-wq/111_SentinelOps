import jwt
import pytest

from app.api.deps import ROLE_PERMISSIONS
from app.core import security
from tests.conftest import PASSWORD

API = "/api/v1"


def login(client, user, password=PASSWORD):
    return client.post(f"{API}/auth/login", json={"email": user.email, "password": password})


def test_login_and_me(client, make_user):
    user = make_user("soc_analyst")
    tokens = login(client, user).json()
    me = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}).json()
    assert me["email"] == user.email and "alerts:manage" in me["permissions"]
    assert "password_hash" not in me
    assert user.password_hash.startswith("$argon2id$")


def test_wrong_password_and_unknown_user_look_identical(client, make_user):
    a = login(client, make_user(), "wrong-password-123!A")
    b = client.post(f"{API}/auth/login", json={"email": "nobody@example.com", "password": "x"})
    assert a.status_code == b.status_code == 401
    assert a.json()["error"]["message"] == b.json()["error"]["message"]


def test_account_locks_after_repeated_failures(client, make_user, db):
    user = make_user()
    for _ in range(5):
        login(client, user, "wrong")
    assert login(client, user).status_code == 401
    db.refresh(user)
    assert user.locked_until is not None


def test_login_rate_limit(client, make_user, monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "rate_limit_login_per_minute", 2)
    user = make_user()
    codes = [login(client, user).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_refresh_rotates_and_reuse_revokes_session(client, make_user):
    first = login(client, make_user()).json()
    second = client.post(f"{API}/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert second.status_code == 200
    replay = client.post(f"{API}/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert replay.status_code == 401
    headers = {"Authorization": f"Bearer {second.json()['access_token']}"}
    assert client.get(f"{API}/auth/me", headers=headers).status_code == 401


def test_logout_invalidates_access_token(client, auth):
    headers = auth()
    assert client.post(f"{API}/auth/logout", headers=headers).status_code == 204
    assert client.get(f"{API}/auth/me", headers=headers).status_code == 401


def test_refresh_token_is_not_an_access_token(client, make_user):
    token = login(client, make_user()).json()["refresh_token"]
    r = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401


def test_forged_and_unsigned_tokens_rejected(client, make_user):
    user = make_user()
    claims = {"sub": str(user.id), "sid": str(user.id), "typ": "access", "exp": 9999999999,
              "jti": "x", "iss": "sentinelops"}
    for token in (jwt.encode(claims, "k" * 40, algorithm="HS256"), jwt.encode(claims, None, algorithm="none")):
        assert client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    with pytest.raises(jwt.PyJWTError):
        security.decode_token(jwt.encode(claims, "k" * 40), "access")


PROTECTED = ["/users", "/sources", "/events", "/detections", "/rules", "/alerts", "/incidents",
             "/analytics/top-rules", "/audit"]


@pytest.mark.parametrize("path", PROTECTED)
def test_every_domain_requires_authentication(client, path):
    assert client.get(API + path).status_code == 401


@pytest.mark.parametrize(("role", "path", "expected"), [
    ("read_only", "/alerts", 200), ("read_only", "/audit", 403), ("read_only", "/users", 403),
    ("soc_analyst", "/audit", 403), ("incident_responder", "/users", 403),
    ("soc_analyst", "/events/failures", 403), ("security_admin", "/audit", 200),
    ("security_admin", "/users", 200),
])
def test_role_access(client, auth, role, path, expected):
    assert client.get(API + path, headers=auth(role)).status_code == expected


@pytest.mark.parametrize("role", ["read_only", "soc_analyst", "incident_responder"])
def test_only_admin_manages_rules_and_sources(client, auth, role):
    headers = auth(role)
    assert client.post(f"{API}/sources", headers=headers,
                       json={"name": "abc", "source_type": "cloud"}).status_code == 403
    rules = client.get(f"{API}/rules", headers=headers).json()["items"]
    r = client.patch(f"{API}/rules/{rules[0]['id']}", headers=headers, json={"enabled": False})
    assert r.status_code == 403


def test_read_only_has_no_write_permission():
    assert all(p.endswith(":read") for p in ROLE_PERMISSIONS["read_only"])


def test_admin_user_lifecycle_and_audit(client, auth, make_user):
    admin = auth("security_admin")
    weak = client.post(f"{API}/users", headers=admin, json={
        "email": "new@example.com", "full_name": "N", "role": "soc_analyst", "password": "short-secret"})
    assert weak.status_code == 422 and "short-secret" not in weak.text
    created = client.post(f"{API}/users", headers=admin, json={
        "email": "New@Example.com", "full_name": "N", "role": "soc_analyst", "password": PASSWORD})
    assert created.status_code == 201 and created.json()["email"] == "new@example.com"
    victim = make_user("soc_analyst")
    headers = auth(user=victim)
    client.patch(f"{API}/users/{victim.id}", headers=admin, json={"is_active": False})
    assert client.get(f"{API}/auth/me", headers=headers).status_code == 401
    assert login(client, victim).status_code == 401
    actions = {a["action"] for a in client.get(f"{API}/audit?page_size=100", headers=admin).json()["items"]}
    assert {"user.created", "user.updated", "auth.login"} <= actions


def test_last_admin_cannot_be_removed(client, auth, make_user):
    user = make_user("security_admin")
    r = client.patch(f"{API}/users/{user.id}", headers=auth(user=user), json={"role": "read_only"})
    assert r.status_code == 409


def test_audit_log_is_append_only(client, auth, db):
    from sqlalchemy import text
    from sqlalchemy.exc import DatabaseError
    auth()
    for statement in ("delete from audit_logs", "update audit_logs set action='x'", "truncate audit_logs"):
        with pytest.raises(DatabaseError):
            db.execute(text(statement))
        db.rollback()
