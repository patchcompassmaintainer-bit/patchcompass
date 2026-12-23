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
        "login": "tester@example.com", "display_name": "tester@example.com", "role": "admin", "must_change": False, "mode": "iap",
        "demo": False}


def test_unregistered_people_are_refused(client):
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


def test_repeated_failures_lock_the_id_for_that_address(client, local):
    for _ in range(local.LOCK_PAIR):
        assert sign_in(client, "tester@example.com", "wrong-password", ip="203.0.113.9").status_code == 401
    r = sign_in(client, "tester@example.com", "admin-password-1", ip="203.0.113.9")
    assert (r.status_code, r.headers["x-auth"]) == (429, "locked")
    # Someone else's failures do not keep the member out from their own address
    assert sign_in(client, "tester@example.com", "admin-password-1", ip="198.51.100.1").status_code == 200
    assert sign_in(client, "nobody", "whatever-password").status_code == 401  # Unknown IDs look the same as wrong passwords
    # An address that is not an IP address is ignored, not stored
    assert sign_in(client, "tester@example.com", "admin-password-1", ip="<script>").status_code == 200
    with local.pool.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM login_attempts WHERE ip LIKE '<%'").fetchone()["n"] == 0


def test_an_id_is_refused_after_many_failures_from_anywhere(client, local):
    with local.pool.connection() as conn:
        conn.execute("INSERT INTO login_attempts (login, ip, ok) SELECT %s, '192.0.2.' || n, false FROM generate_series(1, %s) n",
                     (local._key("sign-in:tester@example.com"), local.LOCK_LOGIN))
    try:
        assert sign_in(client, "tester@example.com", "admin-password-1").status_code == 429
        out = local.reset_from_cli("TESTER@example.com")  # Recovery: scripts/reset-password.sh
        password = out.split(": ")[1].split("\n")[0]
        assert sign_in(client, "tester@example.com", password).json()["must_change"] is True
    finally:
        with local.pool.connection() as conn:  # Put the admin back for the tests that follow
            conn.execute("DELETE FROM login_attempts")
            conn.execute("UPDATE users SET temporary_until = NULL, password_hash = %s WHERE login = 'tester@example.com'",
                         (local.hash_password("admin-password-1"),))


def test_text_typed_as_an_id_is_not_stored(client, local):
    secret = "My-Real-Password-123"  # Typed into the ID field by mistake
    assert sign_in(client, secret, "x").status_code == 401
    assert sign_in(client, "bad\x00id", "x").status_code == 401
    with local.pool.connection() as conn:
        attempts = [r["login"] for r in conn.execute("SELECT login FROM login_attempts")]
        logged = conn.execute("SELECT count(*) AS n FROM audit_logs WHERE actor ILIKE %s OR detail::text ILIKE %s",
                              (f"%{secret}%", f"%{secret}%")).fetchone()["n"]
        fails = conn.execute("SELECT count(*) AS n FROM audit_logs WHERE action = 'login.fail' AND actor NOT IN (SELECT login FROM users)")
    assert all(len(a) == 64 and secret.lower() not in a for a in attempts) and logged == 0
    assert fails.fetchone()["n"] == 0  # Only failures for real members reach the audit log


def test_initial_password_stops_working_mid_session(client, local):
    password = add(client, "dave", headers=local.admin_headers).json()["password"]
    s = session(sign_in(client, "dave", password).json()["token"])
    assert client.get("/api/auth/me", headers=s).status_code == 200
    with local.pool.connection() as conn:
        conn.execute("UPDATE users SET temporary_until = now() - interval '1 minute' WHERE login = 'dave'")
    assert client.get("/api/auth/me", headers=s).status_code == 401
    assert client.post("/api/auth/password", json={"current": password, "new": "dave-password-123"}, headers=s).status_code == 401


def test_guessing_the_current_password_is_limited(client, local):
    password = add(client, "erin", headers=local.admin_headers).json()["password"]
    s = session(sign_in(client, "erin", password).json()["token"])
    change = lambda cur: client.post("/api/auth/password", json={"current": cur, "new": "erin-password-123"}, headers=s)  # noqa: E731
    for _ in range(local.LOCK_PAIR):
        assert change("a-wrong-guess").status_code == 422
    assert change(password).status_code == 429
    assert sign_in(client, "erin", password).status_code == 200  # Signing in is counted separately
    # A new initial password from an administrator ends the lock
    erin = member_id(client, "erin", local.admin_headers)
    password = client.post(f"/api/members/{erin}/password", headers=local.admin_headers).json()["password"]
    s = session(sign_in(client, "erin", password).json()["token"])
    # Text typed into the sign-in form cannot count against someone's password change
    for _ in range(local.LOCK_PAIR):
        sign_in(client, "password:erin", "x")
    assert change(password).status_code == 200


def test_a_session_is_not_issued_for_a_password_replaced_meanwhile(client, local, monkeypatch):
    password = add(client, "henry", headers=local.admin_headers).json()["password"]
    henry = member_id(client, "henry", local.admin_headers)
    real = local.check_password

    def slow(given, stored):  # An administrator issues a new password while this sign-in is still hashing
        ok = real(given, stored)
        monkeypatch.setattr(local, "check_password", real)
        client.post(f"/api/members/{henry}/password", headers=local.admin_headers)
        return ok

    monkeypatch.setattr(local, "check_password", slow)
    assert sign_in(client, "henry", password).status_code == 401
    with local.pool.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM sessions WHERE user_id = %s", (henry,)).fetchone()["n"] == 0


def test_sign_in_is_refused_while_hashing_is_saturated(client, local, monkeypatch):
    import threading
    busy = threading.BoundedSemaphore(1)
    busy.acquire()
    full = type("Full", (), {"acquire": lambda self, timeout: busy.acquire(timeout=0.01), "release": busy.release})
    monkeypatch.setattr(local, "_hashing", full())
    assert sign_in(client, "tester@example.com", "admin-password-1").status_code == 503


def test_prune_removes_old_attempts_and_ended_sessions(client, local):
    ids = []
    for name in ("ivy", "jack", "kim"):  # Sessions: past the maximum, idle too long, and still good
        password = add(client, name, headers=local.admin_headers).json()["password"]
        assert sign_in(client, name, password).status_code == 200
        ids.append(member_id(client, name, local.admin_headers))
    with local.pool.connection() as conn:
        conn.execute("INSERT INTO login_attempts (at, login, ok) VALUES (now() - interval '2 days', 'old', false)")
        conn.execute("UPDATE sessions SET expires_at = now() - interval '1 minute' WHERE user_id = %s", (ids[0],))
        conn.execute("UPDATE sessions SET last_seen_at = now() - interval '13 hours' WHERE user_id = %s", (ids[1],))
    local.prune()
    with local.pool.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM login_attempts WHERE login = 'old'").fetchone()["n"] == 0
        left = [r["user_id"] for r in conn.execute("SELECT user_id FROM sessions WHERE user_id = ANY(%s)", (ids,))]
    assert left == [ids[2]]


def test_must_change_and_viewer_cannot_use_any_write_route(client, local):
    """Walk every route: a missing role check on a future route fails here."""
    from app.main import app

    add(client, "frank", headers=local.admin_headers)
    fresh = session(sign_in(client, "gina", add(client, "gina", headers=local.admin_headers).json()["password"]).json()["token"])
    frank = member_id(client, "frank", local.admin_headers)
    password = client.post(f"/api/members/{frank}/password", headers=local.admin_headers).json()["password"]
    viewer = session(sign_in(client, "frank", password).json()["token"])
    client.post("/api/auth/password", json={"current": password, "new": "frank-password-12"}, headers=viewer)
    assert client.get("/api/assets", headers=viewer).status_code == 200

    open_routes = {"/healthz", "/api/auth/login", "/api/auth/logout", "/api/auth/me", "/api/auth/password", "/api/ingest"}
    checked = 0
    for path, methods in app.openapi()["paths"].items():  # Includes the routes of included routers
        url = path.replace("{slug}", "nginx").replace("{cve_id}", "CVE-2099-0001")
        for name in ("{member_id}", "{installation_id}", "{app_id}"):
            url = url.replace(name, "1")
        for method in (m.upper() for m in methods):
            if path in open_routes:
                continue
            gina = client.request(method, url, headers=fresh)  # gina still has her initial password
            assert (gina.status_code, gina.headers.get("x-auth")) == (403, "password"), (method, path)
            if method != "GET" or path.startswith("/api/members"):
                assert client.request(method, url, headers=viewer).status_code == 403, (method, path)
                checked += 1
    assert checked >= 19 and open_routes <= set(app.openapi()["paths"])


def test_iap_ignores_a_leftover_initial_password(client):
    add(client, "moved@example.com")
    from app.db import pool
    with pool.connection() as conn:
        conn.execute("UPDATE users SET temporary_until = now() + interval '1 day' WHERE login = 'moved@example.com'")
    assert client.get("/api/assets", headers=as_("moved@example.com")).status_code == 200
    assert client.get("/api/auth/me", headers=as_("moved@example.com")).json()["must_change"] is False


def test_first_admin_in_local_mode(local):
    with local.pool.connection() as conn:
        conn.execute("CREATE TEMP TABLE keep AS SELECT * FROM users")
        conn.execute("DELETE FROM users")
        try:
            conn.commit()
            local.bootstrap("root", "")  # No password: nobody is created
            local.bootstrap("ops team", "first-admin-password")  # Nor someone who could never sign in
            local.bootstrap("root", "x" * (local.MAX_PASSWORD + 1))
            assert conn.execute("SELECT count(*) AS n FROM users").fetchone()["n"] == 0
            conn.commit()
            local.bootstrap("root", "first-admin-password")
            local.bootstrap("other", "another-password-1")  # Runs at every start; only the first one creates
            rows = conn.execute("SELECT login, role, password_hash, temporary_until FROM users").fetchall()
            assert [(r["login"], r["role"], r["temporary_until"]) for r in rows] == [("root", "admin", None)]
            assert local.check_password("first-admin-password", rows[0]["password_hash"])
        finally:
            conn.execute("DELETE FROM users")
            conn.execute("INSERT INTO users OVERRIDING SYSTEM VALUE SELECT * FROM keep")
            conn.execute("DROP TABLE keep")


def test_passwords_are_hashed():
    from app import members

    stored = members.hash_password("correct horse battery")
    assert stored.startswith("scrypt$") and "correct" not in stored
    assert members.check_password("correct horse battery", stored)
    assert not members.check_password("correct horse batter", stored)
    assert not members.check_password("x", None) and not members.check_password("x", "garbage")


def test_advisory_lock_keys_are_distinct():
    from app import db
    keys = [value for name, value in vars(db).items() if name.endswith("_LOCK")]
    assert len(keys) == 6 and len(set(keys)) == 6  # A shared key once made member changes wait for the worker


def test_version_is_the_same_everywhere_the_backend_states_it(client):
    import tomllib
    from pathlib import Path

    import app
    declared = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text())["project"]["version"]
    assert app.__version__ == declared == client.get("/healthz").json()["version"]


def test_public_demo_account(client, local, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(local, "settings", type("S", (), {**{f: getattr(settings, f) for f in settings.__dataclass_fields__},
                                                          "demo_account": "demo", "demo_password": "try-patchcompass"})())
    local.ensure_demo()
    local.ensure_demo()  # At every start
    s = session(sign_in(client, "demo", "try-patchcompass").json()["token"])
    me = client.get("/api/auth/me", headers=s).json()
    assert (me["role"], me["must_change"], me["demo"]) == ("viewer", False, True)
    assert client.get("/api/assets", headers=s).status_code == 200
    assert client.post("/api/sync", headers=s).status_code == 403  # A viewer
    # Nobody can take the account away from the other visitors
    assert client.post("/api/auth/password", json={"current": "try-patchcompass", "new": "mine-now-12345"}, headers=s).status_code == 409
    demo = member_id(client, "demo", local.admin_headers)
    edit = {"display_name": "x", "role": "admin", "disabled": False}
    assert client.put(f"/api/members/{demo}", json=edit, headers=local.admin_headers).status_code == 409
    assert client.post(f"/api/members/{demo}/password", headers=local.admin_headers).status_code == 409
    assert client.delete(f"/api/members/{demo}", headers=local.admin_headers).status_code == 409
    # One visitor's failures do not lock the others out: they are counted per address
    for _ in range(local.LOCK_PAIR):
        assert sign_in(client, "demo", "wrong", ip="203.0.113.50").status_code == 401
    assert sign_in(client, "demo", "try-patchcompass", ip="203.0.113.50").status_code == 429
    assert sign_in(client, "demo", "try-patchcompass", ip="198.51.100.7").status_code == 200
    # Changed by hand in the database: the next start puts it back
    with local.pool.connection() as conn:
        conn.execute("UPDATE users SET role = 'admin', disabled_at = now() WHERE login = 'demo'")
    local.ensure_demo()
    again = session(sign_in(client, "demo", "try-patchcompass").json()["token"])
    assert client.get("/api/auth/me", headers=again).json()["role"] == "viewer"
    assert client.get("/api/auth/me", headers=local.admin_headers).json()["demo"] is False
    # An ID that already belongs to somebody is never taken over
    with local.pool.connection() as conn:
        conn.execute("UPDATE users SET role = 'editor', created_by = 'admin' WHERE login = 'demo'")
    local.ensure_demo()
    assert client.get("/api/auth/me", headers=again).json()["role"] == "editor"
