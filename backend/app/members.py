"""Members, roles and sign-in.

The web tells the api who is asking: in local mode the session token from its cookie (x-session), in iap mode the email
address that IAP verified (x-actor). Only this module decides who that is and what they may do; the web merely hides
controls the person cannot use.
"""

import base64
import hashlib
import ipaddress
import logging
import re
import secrets
import sys
import threading
from datetime import UTC, datetime, timedelta
from functools import cache
from typing import Literal, get_args
from urllib.parse import unquote

from fastapi import APIRouter, Depends, Header, HTTPException
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, Field

from .config import settings
from .db import MEMBER_LOCK, audit, pool
from .i18n import msg, t
from .validation import NO_CONTROL, strip_control

log = logging.getLogger(__name__)

Role = Literal["viewer", "editor", "admin"]  # In rising order
RANK = {role: i for i, role in enumerate(get_args(Role))}
MIN_PASSWORD, MAX_PASSWORD = 12, 128
SESSION_IDLE = timedelta(hours=12)
SESSION_MAX = timedelta(days=7)
SEEN_EVERY = timedelta(minutes=1)        # How often a session's last use is written
IAP_SEEN_EVERY = timedelta(minutes=10)   # The same for IAP, where there are no sessions
TEMPORARY = timedelta(days=7)  # How long an initial password issued by an admin works
LOCK_WINDOW = timedelta(minutes=15)
# Failures within LOCK_WINDOW that stop further tries: for one ID from one address, for one ID from anywhere, and for one address.
# The lock is per ID and address so that someone else's failures do not easily keep a member out (see _locked)
LOCK_PAIR, LOCK_LOGIN, LOCK_IP = 10, 50, 50
LOGIN = re.compile(r"[A-Za-z0-9._@+-]{1,200}")
# No 0/O, 1/l/I: initial passwords are read out or copied by hand
ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
SCRYPT = {"n": 2**15, "r": 8, "p": 1}
_hashing = threading.BoundedSemaphore(4)  # Each scrypt run uses about 32 MB; never run while holding a DB connection
COLUMNS = "id, login, display_name, role, temporary_until, disabled_at, created_at, updated_at, last_login_at, created_by"


def auth_mode() -> str:
    return settings.auth_mode


def is_local() -> bool:
    """Members sign in here with an ID and password. Otherwise IAP has signed them in, and there are no passwords or sessions."""
    return auth_mode() != "iap"


# ---- Passwords and tokens ----

def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    # Under a flood of sign-in attempts, refuse instead of queueing: waiting requests would use up the threads all requests need
    if not _hashing.acquire(timeout=0.5):
        raise HTTPException(503, msg("auth.busy"))
    try:
        return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=64 * 1024 * 1024)
    finally:
        _hashing.release()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, **SCRYPT)
    return f"scrypt${SCRYPT['n']}${SCRYPT['r']}${SCRYPT['p']}${_b64(salt)}${_b64(digest)}"


def check_password(password: str, stored: str | None) -> bool:
    """Always spends the same time, also for unknown IDs, so that response times do not reveal which IDs exist."""
    try:
        kind, n, r, p, salt, digest = (stored or _dummy()).split("$")
        assert kind == "scrypt"
        got = _scrypt(password, base64.b64decode(salt), int(n), int(r), int(p))
    except (ValueError, AssertionError):
        return False
    return stored is not None and secrets.compare_digest(got, base64.b64decode(digest))


@cache
def _dummy() -> str:
    return hash_password(secrets.token_hex(16))


def temporary_password() -> str:
    return "-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(4))


def _token_hash(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def check_new_password(password: str, login: str, current: str = "") -> None:
    if len(password) < MIN_PASSWORD:
        raise HTTPException(422, msg("auth.password_short", MIN_PASSWORD))
    if len(password) > MAX_PASSWORD:
        raise HTTPException(422, msg("auth.password_long", MAX_PASSWORD))
    if password.lower() == login.lower() or (current and password == current):
        raise HTTPException(422, msg("auth.password_same"))


# ---- Who is asking ----

def _deny(status: int, detail: str, reason: str) -> HTTPException:
    # x-auth tells the web what to do: login = go to the sign-in page, password = change it first, member = not registered.
    # On the sign-in endpoint it says why it failed: failed, expired or locked
    return HTTPException(status, detail, headers={"x-auth": reason})


def _iap_user(conn, login: str) -> dict:
    user = conn.execute(f"SELECT {COLUMNS} FROM users WHERE lower(login) = lower(%s) AND disabled_at IS NULL", (login,)).fetchone()
    if not user:
        raise _deny(403, msg("auth.not_member", login), "member")
    if user["last_login_at"] is None or user["last_login_at"] < datetime.now(UTC) - IAP_SEEN_EVERY:
        conn.execute("UPDATE users SET last_login_at = now() WHERE id = %s AND (last_login_at IS NULL OR last_login_at < now() - %s)",
                     (user["id"], IAP_SEEN_EVERY))
    return user


def _session_user(conn, token: str) -> dict:
    token_hash = _token_hash(token)
    user = conn.execute(f"""
        SELECT {", ".join("u." + c for c in COLUMNS.split(", "))}, s.last_seen_at FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = %s AND s.expires_at > now() AND s.last_seen_at > now() - %s AND u.disabled_at IS NULL
          AND (u.temporary_until IS NULL OR u.temporary_until > now())""",  # An initial password also stops working mid-session
                        (token_hash, SESSION_IDLE)).fetchone()
    if not user:
        raise _deny(401, msg("auth.required"), "login")
    if user.pop("last_seen_at") < datetime.now(UTC) - SEEN_EVERY:
        # The condition is repeated in SQL: a page makes several requests at once, and one of them is enough
        conn.execute("UPDATE sessions SET last_seen_at = now() WHERE token_hash = %s AND last_seen_at < now() - %s",
                     (token_hash, SEEN_EVERY))
    return user


def current_user(x_session: str = Header(""), x_actor: str = Header("")) -> dict:
    """The member making the request. Initial passwords are allowed here (see signed_in)."""
    identity = x_session if is_local() else unquote(x_actor)[:200]
    if not identity:  # Before taking a connection: the sign-in page asks this for every visitor
        raise _deny(401, msg("auth.required"), "login")
    with pool.connection() as conn:
        return _session_user(conn, identity) if is_local() else _iap_user(conn, identity)


def must_change(user: dict) -> bool:
    """Still on an initial password. Passwords are not used with IAP, so a leftover flag from local mode is ignored there."""
    return user["temporary_until"] is not None and is_local()


def signed_in(user: dict = Depends(current_user)) -> dict:
    """Any member who may use the app. Someone still on an initial password must change it first."""
    if must_change(user):
        raise _deny(403, msg("auth.password_change"), "password")
    return user


def _require(role: Role):
    def check(user: dict = Depends(signed_in)) -> dict:
        if RANK[user["role"]] < RANK[role]:
            raise HTTPException(403, msg("auth.forbidden"))
        return user
    return check


_editor_user, _admin_user = _require("editor"), _require("admin")


def editor(user: dict = Depends(_editor_user)) -> str:
    """For routes that change data: the member's ID, for the audit log."""
    return user["login"]


def admin(user: dict = Depends(_admin_user)) -> str:
    return user["login"]


def bootstrap(login: str = settings.initial_admin, password: str = settings.initial_password) -> None:
    """Create the first administrator from the environment while no member exists."""
    login, local = login.strip(), is_local()
    with pool.connection() as conn:
        if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (MEMBER_LOCK,))  # The api may run as several instances
        if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return
        if not login or (local and not password):
            log.warning("No members yet: set %s to create the first administrator",
                        "INITIAL_ADMIN_ID and INITIAL_ADMIN_PASSWORD" if local else "ADMIN_EMAIL")
            return
        # A member that could never sign in must not be created: the first administrator is only created once
        if not LOGIN.fullmatch(login) or (not local and "@" not in login):
            log.error("No members yet, and %s cannot be used as an ID: %s", "INITIAL_ADMIN_ID" if local else "ADMIN_EMAIL",
                      "use 1 to 200 letters, digits or . _ @ + -" if local else "use the email address of a Google account")
            return
        if local and len(password) > MAX_PASSWORD:
            log.error("No members yet, and INITIAL_ADMIN_PASSWORD is longer than %d characters: shorten it", MAX_PASSWORD)
            return
        if local and len(password) < MIN_PASSWORD:
            log.warning("INITIAL_ADMIN_PASSWORD is shorter than %d characters: change the password after signing in", MIN_PASSWORD)
        conn.execute("INSERT INTO users (login, display_name, role, password_hash, created_by) VALUES (%s, %s, 'admin', %s, 'setup')",
                     (login, login, hash_password(password) if local else None))
        audit(conn, "setup", "member.create", {"login": login, "role": "admin"})
        log.info("Created the first administrator: %s", login)


DEMO_CREATOR = "demo setup"  # created_by of the demo viewer: not a valid ID, so no member can have made a row that carries it


def demo_account() -> str:
    """ID of the public demo viewer, or "" when this is not a public demo."""
    return settings.demo_account if is_local() and settings.demo_password else ""


def is_demo(login: str) -> bool:
    return bool(demo_account()) and login.lower() == demo_account().lower()


def ensure_demo() -> None:
    """At every start, put the demo viewer back as the environment describes it: enabled, a viewer, with the published password."""
    name, password = demo_account(), settings.demo_password
    if not name:
        return
    if not LOGIN.fullmatch(name) or len(password) > MAX_PASSWORD or name.lower() == settings.initial_admin.strip().lower():
        log.error("DEMO_ACCOUNT / DEMO_PASSWORD cannot be used: the ID must be a valid ID other than the first administrator's")
        return
    with pool.connection() as conn:
        row = conn.execute("SELECT password_hash, created_by FROM users WHERE lower(login) = lower(%s)", (name,)).fetchone()
    if row and row["created_by"] != DEMO_CREATOR:  # Somebody's own account: never take it over
        log.error("DEMO_ACCOUNT names an existing member (%s): choose another ID, or delete that member first", name)
        return
    hashed = row["password_hash"] if row and check_password(password, row["password_hash"]) else hash_password(password)
    with pool.connection() as conn:
        conn.execute("""
            INSERT INTO users (login, display_name, role, password_hash, created_by) VALUES (%s, 'Demo', 'viewer', %s, %s)
            ON CONFLICT (lower(login)) DO UPDATE SET role = 'viewer', password_hash = EXCLUDED.password_hash,
              temporary_until = NULL, disabled_at = NULL WHERE users.created_by = %s""", (name, hashed, DEMO_CREATOR, DEMO_CREATOR))
    log.info("Public demo: anyone can sign in as the viewer %s", name)


def _not_demo(login: str) -> None:
    if is_demo(login):
        raise HTTPException(409, msg("member.demo"))


# ---- Sign-in ----

router = APIRouter()


class Credentials(BaseModel):
    login: str = Field(max_length=200)
    password: str = Field(max_length=MAX_PASSWORD)
    ip: str = Field("", max_length=100)
    user_agent: str = Field("", max_length=300)


def _local_only() -> None:
    if not is_local():
        raise HTTPException(400, msg("auth.local_only"))


def _key(name: str) -> str:
    """What login_attempts stores in place of the ID as typed: people sometimes type a password into the ID field."""
    return hashlib.sha256(name.strip().lower().encode()).hexdigest()


def _unlock(conn, login: str) -> None:
    """A new initial password also ends a lock, so the member can use it at once."""
    conn.execute("DELETE FROM login_attempts WHERE lower(login) = ANY(%s)", ([_key("sign-in:" + login), _key("password:" + login)],))


def prune() -> None:
    """Called by the worker: sign-in attempts are only needed for LOCK_WINDOW, and ended sessions not at all."""
    with pool.connection() as conn:
        conn.execute("DELETE FROM login_attempts WHERE at < now() - interval '1 day'")
        conn.execute("DELETE FROM sessions WHERE expires_at < now() OR last_seen_at < now() - %s", (SESSION_IDLE,))


def _address(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""


def _locked(conn, key: str, ip: str = "") -> bool:
    """Too many failures within LOCK_WINDOW. Failures for an ID count from its last successful sign-in."""
    # Each count is a short range of login_attempts_login or login_attempts_ip, however many rows other IDs have added
    n = conn.execute("""
        WITH since AS (SELECT greatest(now() - %(w)s, coalesce(max(at), '-infinity')) AS t
                       FROM login_attempts WHERE lower(login) = %(k)s AND ok)
        SELECT (SELECT count(*) FROM login_attempts, since WHERE lower(login) = %(k)s AND at > since.t AND NOT ok) AS by_login,
               (SELECT count(*) FROM login_attempts, since WHERE lower(login) = %(k)s AND at > since.t AND NOT ok AND ip = %(ip)s) AS pair,
               (SELECT count(*) FROM login_attempts WHERE ip = %(ip)s AND %(ip)s <> '' AND at > now() - %(w)s AND NOT ok) AS by_ip
        """, {"w": LOCK_WINDOW, "k": key, "ip": ip}).fetchone()
    return n["pair"] >= LOCK_PAIR or n["by_login"] >= LOCK_LOGIN or n["by_ip"] >= LOCK_IP


def _refuse_if_locked(conn, key: str, ip: str = "", *, sign_in: bool = False) -> None:
    """Called before and after hashing: attempts sent at the same moment all pass the first check."""
    if _locked(conn, key, ip):
        # The key, not the text as typed: people sometimes type a password into the ID field
        log.warning("%s refused, too many failures: id #%s address %s", "sign-in" if sign_in else "password change", key[:12], ip or "-")
        # Only the sign-in page reads x-auth; on other pages the web would take it for an instruction
        raise _deny(429, msg("auth.locked"), "locked") if sign_in else HTTPException(429, msg("auth.locked"))


@router.post("/api/auth/login")
def login(body: Credentials):
    _local_only()
    name, ip = body.login.strip(), _address(body.ip)
    key = _key("sign-in:" + name)  # Prefixed, so that text typed here can never count against another kind of attempt
    if is_demo(name):  # Everyone shares this ID: count failures per address, or one visitor could lock all the others out
        key = _key(f"sign-in:{name}@{ip}")
    with pool.connection() as conn:
        _refuse_if_locked(conn, key, ip, sign_in=True)
        user = conn.execute("""SELECT id, login, password_hash, temporary_until, disabled_at, temporary_until < now() AS expired
                               FROM users WHERE lower(login) = lower(%s)""", (name,)).fetchone() if LOGIN.fullmatch(name) else None
    # The connection is released while hashing, so slow sign-in attempts cannot use up the pool
    ok = check_password(body.password, user and user["password_hash"]) and user["disabled_at"] is None
    expired = ok and bool(user["expired"])
    token = secrets.token_urlsafe(32)
    with pool.connection() as conn:
        _refuse_if_locked(conn, key, ip, sign_in=True)
        if ok and not expired:
            # Only if the password checked above is still the member's: it may have been changed or reset while hashing
            ok = conn.execute("""INSERT INTO sessions (token_hash, user_id, expires_at, ip, user_agent)
                                 SELECT %s, id, now() + %s, %s, %s FROM users
                                 WHERE id = %s AND password_hash = %s AND disabled_at IS NULL""",
                              (_token_hash(token), SESSION_MAX, ip, strip_control(body.user_agent),
                               user["id"], user["password_hash"])).rowcount == 1
        signed = ok and not expired
        conn.execute("INSERT INTO login_attempts (login, ip, ok) VALUES (%s, %s, %s)", (key, ip, signed))
        if user:  # An ID that is not a member's is not written to the audit log: anyone can send those, with any text
            audit(conn, user["login"], "login.ok" if signed else "login.fail", {"ip": ip})
        if signed:
            conn.execute("UPDATE users SET last_login_at = now() WHERE id = %s", (user["id"],))
    if not ok:
        raise _deny(401, msg("auth.failed"), "failed")
    if expired:
        raise _deny(401, msg("auth.expired_temporary"), "expired")
    return {"token": token, "max_age": int(SESSION_MAX.total_seconds()), "must_change": user["temporary_until"] is not None}


@router.post("/api/auth/logout")
def logout(x_session: str = Header("")):
    if x_session:
        with pool.connection() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = %s", (_token_hash(x_session),))
    return {}


@router.get("/api/auth/me")
def me(user: dict = Depends(current_user)):
    return {"login": user["login"], "display_name": user["display_name"], "role": user["role"],
            "must_change": must_change(user), "mode": auth_mode(), "demo": is_demo(user["login"])}


class PasswordChange(BaseModel):
    current: str = Field(max_length=MAX_PASSWORD)
    new: str = Field(max_length=MAX_PASSWORD + 1)


@router.post("/api/auth/password")
def change_password(body: PasswordChange, user: dict = Depends(current_user), x_session: str = Header("")):
    _local_only()
    _not_demo(user["login"])
    key = _key("password:" + user["login"])  # Counted apart from sign-in, so guesses here cannot lock the member out of signing in
    with pool.connection() as conn:
        _refuse_if_locked(conn, key)
        stored = conn.execute("SELECT password_hash FROM users WHERE id = %s", (user["id"],)).fetchone()["password_hash"]
    good = check_password(body.current, stored)
    with pool.connection() as conn:
        _refuse_if_locked(conn, key)
        if not good:
            conn.execute("INSERT INTO login_attempts (login, ok) VALUES (%s, false)", (key,))
            audit(conn, user["login"], "password.fail", {})
    if not good:
        raise HTTPException(422, msg("auth.current_wrong"))
    check_new_password(body.new, user["login"], body.current)
    hashed = hash_password(body.new)
    with pool.connection() as conn:
        # Not if an administrator issued a new initial password in the meantime
        if conn.execute("""UPDATE users SET password_hash = %s, temporary_until = NULL, updated_at = now()
                           WHERE id = %s AND password_hash = %s""", (hashed, user["id"], stored)).rowcount != 1:
            raise HTTPException(409, msg("auth.changed_meanwhile"))
        # Other browsers signed in as this member must sign in again
        conn.execute("DELETE FROM sessions WHERE user_id = %s AND token_hash <> %s", (user["id"], _token_hash(x_session)))
        conn.execute("DELETE FROM login_attempts WHERE lower(login) = %s", (key,))
        audit(conn, user["login"], "password.change", {})
    return {}


# ---- Member management (administrators) ----

class NewMember(BaseModel):
    login: str = Field(max_length=200)
    display_name: str = Field("", max_length=100, pattern=NO_CONTROL)
    role: Role = "viewer"


class MemberEdit(BaseModel):
    display_name: str = Field("", max_length=100, pattern=NO_CONTROL)
    role: Role
    disabled: bool = False


def _member(conn, member_id: int) -> dict:
    row = conn.execute(f"SELECT {COLUMNS} FROM users WHERE id = %s", (member_id,)).fetchone()
    if not row:
        raise HTTPException(404, msg("member.not_found"))
    return row


def _new_initial() -> tuple[str, str]:
    """An initial password and its hash. Call it before opening a connection: hashing is slow."""
    password = temporary_password()
    return password, hash_password(password)


def _issue(conn, member_id: int, initial: tuple[str, str]) -> dict:
    """Set the initial password: it must be changed at the next sign-in, and every session of the member ends."""
    until = conn.execute("""UPDATE users SET password_hash = %s, temporary_until = now() + %s, updated_at = now()
                            WHERE id = %s RETURNING temporary_until""", (initial[1], TEMPORARY, member_id)).fetchone()
    if not until:  # Deleted by another administrator at the same moment
        raise HTTPException(404, msg("member.not_found"))
    conn.execute("DELETE FROM sessions WHERE user_id = %s", (member_id,))
    return {"password": initial[0], "expires_at": until["temporary_until"]}


@router.get("/api/members")
def list_members(_: dict = Depends(_admin_user)):
    with pool.connection() as conn:
        return conn.execute(f"SELECT {COLUMNS} FROM users ORDER BY disabled_at IS NOT NULL, lower(login)").fetchall()


@router.get("/api/members/{member_id}")
def get_member(member_id: int, _: dict = Depends(_admin_user)):
    with pool.connection() as conn:
        return _member(conn, member_id)


@router.post("/api/members", status_code=201)
def add_member(body: NewMember, me: dict = Depends(_admin_user)):
    name = body.login.strip()
    if not LOGIN.fullmatch(name):
        raise HTTPException(422, msg("member.bad_login"))
    if not is_local() and "@" not in name:
        raise HTTPException(422, msg("member.email_required"))
    with pool.connection() as conn:
        if conn.execute("SELECT 1 FROM users WHERE lower(login) = lower(%s)", (name,)).fetchone():
            raise HTTPException(409, msg("member.taken", name))
    initial = _new_initial() if is_local() else None
    with pool.connection() as conn:
        try:
            row = conn.execute("INSERT INTO users (login, display_name, role, created_by) VALUES (%s, %s, %s, %s) RETURNING id",
                               (name, body.display_name.strip(), body.role, me["login"])).fetchone()
        except UniqueViolation:  # Added by another administrator at the same moment
            raise HTTPException(409, msg("member.taken", name)) from None
        issued = _issue(conn, row["id"], initial) if initial else {"password": None, "expires_at": None}
        audit(conn, me["login"], "member.create", {"login": name, "role": body.role})
        return {"member": _member(conn, row["id"]), **issued}


@router.put("/api/members/{member_id}")
def edit_member(member_id: int, body: MemberEdit, me: dict = Depends(_admin_user)):
    with pool.connection() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (MEMBER_LOCK,))  # Two admins demoting each other at once
        before = _member(conn, member_id)
        _not_demo(before["login"])
        disabled = before["disabled_at"] is not None
        if member_id == me["id"] and (body.role != before["role"] or body.disabled):
            raise HTTPException(409, msg("member.self"))
        if before["role"] == "admin" and not disabled and (body.role != "admin" or body.disabled):
            others = conn.execute("SELECT count(*) AS n FROM users WHERE role = 'admin' AND disabled_at IS NULL AND id <> %s",
                                  (member_id,)).fetchone()["n"]
            if not others:
                raise HTTPException(409, msg("member.no_admin"))
        conn.execute("""UPDATE users SET display_name = %s, role = %s, updated_at = now(),
                          disabled_at = CASE WHEN %s THEN coalesce(disabled_at, now()) END WHERE id = %s""",
                     (body.display_name.strip(), body.role, body.disabled, member_id))
        if body.disabled:
            conn.execute("DELETE FROM sessions WHERE user_id = %s", (member_id,))
        audit(conn, me["login"], "member.edit", {"login": before["login"], "before": {"role": before["role"], "disabled": disabled},
                                                 "after": {"role": body.role, "disabled": body.disabled}})
        return _member(conn, member_id)


@router.post("/api/members/{member_id}/password")
def reset_password(member_id: int, me: dict = Depends(_admin_user)):
    _local_only()
    if member_id == me["id"]:
        raise HTTPException(409, msg("member.self_password"))
    initial = _new_initial()
    with pool.connection() as conn:
        member = _member(conn, member_id)
        _not_demo(member["login"])
        issued = _issue(conn, member_id, initial)
        _unlock(conn, member["login"])
        audit(conn, me["login"], "member.password_reset", {"login": member["login"]})
        return {"member": _member(conn, member_id), **issued}


@router.delete("/api/members/{member_id}")
def delete_member(member_id: int, me: dict = Depends(_admin_user)):
    with pool.connection() as conn:
        member = _member(conn, member_id)
        if member_id == me["id"]:
            raise HTTPException(409, msg("member.self"))
        _not_demo(member["login"])
        if member["disabled_at"] is None:
            raise HTTPException(409, msg("member.disable_first"))
        conn.execute("DELETE FROM users WHERE id = %s", (member_id,))
        audit(conn, me["login"], "member.delete", {"login": member["login"], "role": member["role"]})
    return {"deleted": 1}


# ---- Recovery from the command line: scripts/reset-password.sh ID ----

def reset_from_cli(name: str) -> str:
    """Issue a new initial password without signing in, e.g. when the only administrator is locked out or forgot theirs."""
    if not is_local():
        sys.exit(t("auth.local_only"))
    pool.open(wait=True, timeout=30)
    with pool.connection() as conn:
        member = conn.execute(f"SELECT {COLUMNS} FROM users WHERE lower(login) = lower(%s)", (name.strip(),)).fetchone()
        if not member:
            sys.exit(t("member.not_found"))
        issued = _issue(conn, member["id"], _new_initial())
        _unlock(conn, member["login"])
        audit(conn, "command line", "member.password_reset", {"login": member["login"]})
    note = t("member.cli_disabled") if member["disabled_at"] else ""
    return "\n".join(filter(None, [t("member.cli_issued", member["login"], issued["password"], TEMPORARY.days), note]))


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "reset" or not sys.argv[2].strip():
        sys.exit(t("member.cli_usage"))
    print(reset_from_cli(sys.argv[2]))
