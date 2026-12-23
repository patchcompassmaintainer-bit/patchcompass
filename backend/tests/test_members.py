"""Members, roles and sign-in. Runs on PostgreSQL like test_database.py.

docker-compose.test.yml uses AUTH_MODE=iap with ADMIN_EMAIL=tester@example.com, so x-actor identifies the member.
Local sign-in is tested by switching members.auth_mode.
"""

import os

import pytest

pytestmark = pytest.mark.skipif(not os.getenv("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL is not set")
TOKEN = {"x-api-token": "test"}
ADMIN = {**TOKEN, "x-actor": "tester%40example.com"}


def as_(login: str) -> dict:
    return {**TOKEN, "x-actor": login}


@pytest.fixture(scope="module")
def client(api):
    return api


@pytest.fixture
def local(monkeypatch, client):
    from app import members

    monkeypatch.setattr(members, "auth_mode", lambda: "local")
    with members.pool.connection() as conn:
        conn.execute("UPDATE users SET password_hash = %s WHERE login = 'tester@example.com'",
                     (members.hash_password("admin-password-1"),))
        conn.execute("DELETE FROM login_attempts")
    members.admin_headers = session(sign_in(client, "tester@example.com", "admin-password-1").json()["token"])
    return members


def add(client, login, role="viewer", headers=ADMIN):
    return client.post("/api/members", json={"login": login, "display_name": login.split("@")[0], "role": role}, headers=headers)


def sign_in(client, login, password, ip="198.51.100.1"):
    return client.post("/api/auth/login", json={"login": login, "password": password, "ip": ip}, headers=TOKEN)


def session(token: str) -> dict:
    return {**TOKEN, "x-session": token}


def member_id(client, login, headers=ADMIN):
    return next(m["id"] for m in client.get("/api/members", headers=headers).json() if m["login"] == login)


def test_first_admin_is_created_from_the_environment(client):
    assert client.get("/api/auth/me", headers=ADMIN).json() == {
        "login": "tester@example.com", "display_name": "tester@example.com", "role": "admin", "must_change": False, "mode": "iap"}


def test_unregistered_and_disabled_people_are_refused(client):
    r = client.get("/api/assets", headers=as_("stranger@example.com"))
    assert (r.status_code, r.headers["x-auth"]) == (403, "member")
    assert client.get("/api/assets", headers=TOKEN).status_code == 401
    assert client.get("/api/assets").status_code == 401  # The API token is still checked first


def test_roles(client):
    assert add(client, "viewer@example.com").status_code == 201
    assert add(client, "editor@example.com", "editor").status_code == 201
    viewer, editor = as_("viewer@example.com"), as_("editor@example.com")
    body = {"asset": "role-a", "product": "nginx", "version": "1.30.4"}

    assert client.get("/api/assets", headers=viewer).status_code == 200
    assert client.post("/api/installations", json=body, headers=viewer).status_code == 403
    assert client.post("/api/sync", headers=viewer).status_code == 403
    assert client.post("/api/decisions", json={"finding_ids": [1], "state": "open"}, headers=viewer).status_code == 403
    assert client.get("/api/members", headers=viewer).status_code == 403

    assert client.post("/api/installations", json=body, headers=editor).status_code == 201
    assert client.delete("/api/products/nginx", headers=editor).status_code == 403  # Deleting products is for admins
    assert add(client, "x@example.com", headers=editor).status_code == 403
    from app.db import pool  # The audit log names the editor
    with pool.connection() as conn:
        row = conn.execute("SELECT actor FROM audit_logs WHERE action = 'installation.upsert' ORDER BY id DESC LIMIT 1").fetchone()
    assert row["actor"] == "editor@example.com"


def test_iap_members_need_an_email_and_no_password(client):
    assert add(client, "plain-id").status_code == 422
    r = add(client, "iap-user@example.com")
    assert (r.status_code, r.json()["password"]) == (201, None)
    assert add(client, "IAP-USER@example.com").status_code == 409  # IDs ignore case
    assert client.post(f"/api/members/{member_id(client, 'iap-user@example.com')}/password", headers=ADMIN).status_code == 400


def test_admins_cannot_lock_themselves_out(client):
    me = member_id(client, "tester@example.com")
    for change in ({"role": "editor"}, {"role": "admin", "disabled": True}):
        r = client.put(f"/api/members/{me}", json={"display_name": "", **change}, headers=ADMIN)
        assert r.status_code == 409
    assert client.delete(f"/api/members/{me}", headers=ADMIN).status_code == 409


def test_disable_then_delete(client):
    add(client, "leaver@example.com", "editor")
    mid = member_id(client, "leaver@example.com")
    assert client.delete(f"/api/members/{mid}", headers=ADMIN).status_code == 409  # Disable first
    assert client.put(f"/api/members/{mid}", json={"display_name": "Leaver", "role": "editor", "disabled": True},
                      headers=ADMIN).json()["disabled_at"]
    assert client.get("/api/assets", headers=as_("leaver@example.com")).status_code == 403
    assert client.delete(f"/api/members/{mid}", headers=ADMIN).json() == {"deleted": 1}
    assert client.get(f"/api/members/{mid}", headers=ADMIN).status_code == 404


def test_local_sign_in_with_an_initial_password(client, local):
    r = add(client, "alice", "editor", headers=local.admin_headers)
    assert r.status_code == 201
    initial = r.json()["password"]
    assert len(initial) == 19 and r.json()["expires_at"]

    signed = sign_in(client, "Alice", initial).json()  # IDs ignore case
    assert signed["must_change"] is True
    s = session(signed["token"])
    r = client.get("/api/assets", headers=s)
    assert (r.status_code, r.headers["x-auth"]) == (403, "password")
    assert client.get("/api/auth/me", headers=s).json()["must_change"] is True

    change = lambda new, cur=initial: client.post("/api/auth/password", json={"current": cur, "new": new}, headers=s)  # noqa: E731
    assert change("short").status_code == 422
    assert change(initial).status_code == 422
    assert change("alice").status_code == 422
    assert change("a-new-password-1", "wrong").status_code == 422
    assert change("a-new-password-1").status_code == 200
    assert client.get("/api/assets", headers=s).status_code == 200
    assert sign_in(client, "alice", initial).status_code == 401
    assert sign_in(client, "alice", "a-new-password-1").json()["must_change"] is False

    # x-actor is ignored in local mode: only the session counts
    assert client.get("/api/assets", headers=ADMIN).status_code == 401


def test_reset_and_disable_end_sessions(client, local):
    admin = local.admin_headers
    add(client, "bob", "viewer", headers=admin)
    mid = member_id(client, "bob", admin)
    first = client.post(f"/api/members/{mid}/password", headers=admin).json()["password"]
    token = sign_in(client, "bob", first).json()["token"]
    client.post("/api/auth/password", json={"current": first, "new": "bob-password-123"}, headers=session(token))
    assert client.get("/api/assets", headers=session(token)).status_code == 200

    again = client.post(f"/api/members/{mid}/password", headers=admin).json()
    assert client.get("/api/assets", headers=session(token)).status_code == 401
    assert sign_in(client, "bob", "bob-password-123").status_code == 401
    token = sign_in(client, "bob", again["password"]).json()["token"]

    client.put(f"/api/members/{mid}", json={"display_name": "", "role": "viewer", "disabled": True}, headers=admin)
    assert client.get("/api/auth/me", headers=session(token)).status_code == 401
    assert sign_in(client, "bob", again["password"]).status_code == 401

    client.post("/api/auth/logout", headers=admin)
    assert client.get("/api/auth/me", headers=admin).status_code == 401


def test_expired_initial_password(client, local):
    password = add(client, "carol", headers=local.admin_headers).json()["password"]
    with local.pool.connection() as conn:
        conn.execute("UPDATE users SET temporary_until = now() - interval '1 minute' WHERE login = 'carol'")
    r = sign_in(client, "carol", password)
    assert r.status_code == 401 and "expired" in r.json()["detail"]


def test_repeated_failures_lock_the_id(client, local):
    for _ in range(local.LOCK_LOGIN):
        assert sign_in(client, "tester@example.com", "wrong-password", ip="203.0.113.9").status_code == 401
    assert sign_in(client, "tester@example.com", "admin-password-1").status_code == 429
    assert sign_in(client, "nobody", "whatever-password").status_code == 401  # Unknown IDs look the same as wrong passwords


def test_passwords_are_hashed():
    from app import members

    stored = members.hash_password("correct horse battery")
    assert stored.startswith("scrypt$") and "correct" not in stored
    assert members.check_password("correct horse battery", stored)
    assert not members.check_password("correct horse batter", stored)
    assert not members.check_password("x", None) and not members.check_password("x", "garbage")
