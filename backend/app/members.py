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
from typing import Literal
from urllib.parse import unquote

from fastapi import APIRouter, Depends, Header, HTTPException
from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from .config import settings
from .db import pool
from .i18n import msg, t

log = logging.getLogger(__name__)

ROLES = ("viewer", "editor", "admin")
Role = Literal["viewer", "editor", "admin"]
RANK = {r: i for i, r in enumerate(ROLES)}
MIN_PASSWORD, MAX_PASSWORD = 12, 128
SESSION_IDLE = timedelta(hours=12)
SESSION_MAX = timedelta(days=7)
TEMPORARY = timedelta(days=7)  # How long an initial password issued by an admin works
LOCK_WINDOW = timedelta(minutes=15)
# Failures within LOCK_WINDOW that stop further tries: for one ID from one address, for one ID from anywhere, and for one address.
# The lock is per ID and address so that someone else's failures do not easily keep a member out (see _failures)
LOCK_PAIR, LOCK_LOGIN, LOCK_IP = 10, 50, 50
LOGIN = re.compile(r"[A-Za-z0-9._@+-]{1,200}")
# No 0/O, 1/l/I: initial passwords are read out or copied by hand
ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
TEXT = r"^[^\x00-\x1f\x7f]*$"  # PostgreSQL rejects control characters
SCRYPT = {"n": 2**15, "r": 8, "p": 1}
_hashing = threading.BoundedSemaphore(4)  # Each scrypt run uses about 32 MB; never run while holding a DB connection
COLUMNS = "id, login, display_name, role, temporary_until, disabled_at, created_at, updated_at, last_login_at, created_by"


def auth_mode() -> str:
    return settings.auth_mode


def audit(conn, who: str, action: str, detail: dict) -> None:
    conn.execute("INSERT INTO audit_logs (actor, action, detail) VALUES (%s, %s, %s)", (who, action, Jsonb(detail)))


# ---- Passwords and tokens ----

def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    with _hashing:
        digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, maxmem=64 * 1024 * 1024, **SCRYPT)
    return f"scrypt${SCRYPT['n']}${SCRYPT['r']}${SCRYPT['p']}${_b64(salt)}${_b64(digest)}"


def check_password(password: str, stored: str | None) -> bool:
    """Always spends the same time, also for unknown IDs, so that response times do not reveal which IDs exist."""
    try:
        kind, n, r, p, salt, digest = (stored or _dummy()).split("$")
        assert kind == "scrypt"
        with _hashing:
            got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                                 dklen=32, maxmem=64 * 1024 * 1024)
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


def current_user(x_session: str = Header(""), x_actor: str = Header("")) -> dict:
    """The member making the request. Initial passwords are allowed here (see signed_in)."""
    with pool.connection() as conn:
        if auth_mode() == "iap":
            login = unquote(x_actor)[:200]
            if not login:
                raise _deny(401, msg("auth.required"), "login")
            user = conn.execute(f"SELECT {COLUMNS} FROM users WHERE lower(login) = lower(%s) AND disabled_at IS NULL",
                                (login,)).fetchone()
            if not user:
                raise _deny(403, msg("auth.not_member", login), "member")
            conn.execute("""UPDATE users SET last_login_at = now() WHERE id = %s
                            AND (last_login_at IS NULL OR last_login_at < now() - interval '10 minutes')""", (user["id"],))
            return user
        if not x_session:
            raise _deny(401, msg("auth.required"), "login")
        user = conn.execute(f"""
            SELECT {", ".join("u." + c for c in COLUMNS.split(", "))}, s.last_seen_at FROM sessions s JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = %s AND s.expires_at > now() AND s.last_seen_at > now() - %s AND u.disabled_at IS NULL
              AND (u.temporary_until IS NULL OR u.temporary_until > now())""",  # An initial password also stops working mid-session
                            (_token_hash(x_session), SESSION_IDLE)).fetchone()
        if not user:
            raise _deny(401, msg("auth.required"), "login")
        if user.pop("last_seen_at") < datetime.now(UTC) - timedelta(minutes=1):
            conn.execute("UPDATE sessions SET last_seen_at = now() WHERE token_hash = %s", (_token_hash(x_session),))
        return user


def must_change(user: dict) -> bool:
    """Still on an initial password. Passwords are not used with IAP, so a leftover flag from local mode is ignored there."""
    return user["temporary_until"] is not None and auth_mode() != "iap"


def signed_in(user: dict = Depends(current_user)) -> dict:
    """Any member who may use the app. Someone still on an initial password must change it first."""
    if must_change(user):
        raise _deny(403, msg("auth.password_change"), "password")
    return user


def _at_least(role: str):
    def check(user: dict = Depends(signed_in)) -> str:
        if RANK[user["role"]] < RANK[role]:
            raise HTTPException(403, msg("auth.forbidden"))
        return user["login"]
    return check


editor = _at_least("editor")  # Returns the login, for the audit log
admin = _at_least("admin")


def _admin_user(user: dict = Depends(signed_in)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, msg("auth.forbidden"))
    return user


def bootstrap(login: str = settings.initial_admin, password: str = settings.initial_password) -> None:
    """Create the first administrator from the environment while no member exists."""
    login = login.strip()
    with pool.connection() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(72002)")
        if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return
        if not login or (auth_mode() != "iap" and not password):
            log.warning("No members yet: set %s to create the first administrator",
                        "ADMIN_EMAIL" if auth_mode() == "iap" else "BASIC_AUTH_USER and BASIC_AUTH_PASSWORD")
            return
        if auth_mode() != "iap" and len(password) < MIN_PASSWORD:
            log.warning("BASIC_AUTH_PASSWORD is shorter than %d characters: change the password after signing in", MIN_PASSWORD)
        conn.execute("INSERT INTO users (login, display_name, role, password_hash, created_by) VALUES (%s, %s, 'admin', %s, 'setup')",
                     (login, login, hash_password(password) if auth_mode() != "iap" else None))
        audit(conn, "setup", "member.create", {"login": login, "role": "admin"})
        log.info("Created the first administrator: %s", login)


# ---- Sign-in ----

router = APIRouter()


class Credentials(BaseModel):
    login: str = Field(max_length=200)
    password: str = Field(max_length=MAX_PASSWORD)
    ip: str = Field("", max_length=100)
    user_agent: str = Field("", max_length=300)


def _local_only() -> None:
    if auth_mode() == "iap":
        raise HTTPException(400, msg("auth.local_only"))


def _key(name: str) -> str:
    """What login_attempts stores in place of the ID as typed: people sometimes type a password into the ID field."""
    return hashlib.sha256(name.strip().lower().encode()).hexdigest()


def _address(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""


def _locked(conn, key: str, ip: str = "") -> bool:
    """Too many failures within LOCK_WINDOW. Failures for an ID count from its last successful sign-in."""
    n = conn.execute("""
        SELECT count(*) FILTER (WHERE lower(login) = %(k)s AND ip = %(ip)s AND at > since.t) AS pair,
               count(*) FILTER (WHERE lower(login) = %(k)s AND at > since.t) AS by_login,
               count(*) FILTER (WHERE ip = %(ip)s AND %(ip)s <> '') AS by_ip
        FROM login_attempts, (SELECT coalesce(max(at), '-infinity') AS t FROM login_attempts WHERE lower(login) = %(k)s AND ok) since
        WHERE NOT ok AND at > now() - %(w)s""", {"w": LOCK_WINDOW, "k": key, "ip": ip}).fetchone()
    return n["pair"] >= LOCK_PAIR or n["by_login"] >= LOCK_LOGIN or n["by_ip"] >= LOCK_IP


@router.post("/api/auth/login")
def login(body: Credentials):
    _local_only()
    name, ip = body.login.strip(), _address(body.ip)
    key = _key(name)
    with pool.connection() as conn:
        if _locked(conn, key, ip):
            raise _deny(429, msg("auth.locked"), "locked")
        user = conn.execute("SELECT id, login, password_hash, temporary_until, disabled_at FROM users WHERE lower(login) = lower(%s)",
                            (name,)).fetchone() if LOGIN.fullmatch(name) else None
    # The connection is released while hashing, so slow sign-in attempts cannot use up the pool
    ok = check_password(body.password, user and user["password_hash"]) and user["disabled_at"] is None
    expired = ok and user["temporary_until"] is not None and user["temporary_until"] < datetime.now(UTC)
    token = secrets.token_urlsafe(32)
    with pool.connection() as conn:
        conn.execute("INSERT INTO login_attempts (login, ip, ok) VALUES (%s, %s, %s)", (key, ip, ok and not expired))
        if user:  # An ID that is not a member's is not written to the audit log: anyone can send those, with any text
            audit(conn, user["login"], "login.ok" if ok and not expired else "login.fail", {"ip": ip})
        if ok and not expired:
            conn.execute("INSERT INTO sessions (token_hash, user_id, expires_at, ip, user_agent) VALUES (%s, %s, now() + %s, %s, %s)",
                         (_token_hash(token), user["id"], SESSION_MAX, ip, re.sub(r"[\x00-\x1f\x7f]", "", body.user_agent)))
            conn.execute("UPDATE users SET last_login_at = now() WHERE id = %s", (user["id"],))
            conn.execute("DELETE FROM sessions WHERE expires_at < now() OR last_seen_at < now() - %s", (SESSION_IDLE,))
            conn.execute("DELETE FROM login_attempts WHERE at < now() - interval '1 day'")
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
            "must_change": must_change(user), "mode": auth_mode()}


class PasswordChange(BaseModel):
    current: str = Field(max_length=MAX_PASSWORD)
    new: str = Field(max_length=MAX_PASSWORD + 1)


@router.post("/api/auth/password")
def change_password(body: PasswordChange, user: dict = Depends(current_user), x_session: str = Header("")):
    _local_only()
    key = _key("password:" + user["login"])  # Counted apart from sign-in, so guesses here cannot lock the member out of signing in
    with pool.connection() as conn:
        if _locked(conn, key):
            raise HTTPException(429, msg("auth.locked"))
        stored = conn.execute("SELECT password_hash FROM users WHERE id = %s", (user["id"],)).fetchone()["password_hash"]
    if not check_password(body.current, stored):
        with pool.connection() as conn:
            conn.execute("INSERT INTO login_attempts (login, ok) VALUES (%s, false)", (key,))
            audit(conn, user["login"], "password.fail", {})
        raise HTTPException(422, msg("auth.current_wrong"))
    check_new_password(body.new, user["login"], body.current)
    hashed = hash_password(body.new)
    with pool.connection() as conn:
        conn.execute("UPDATE users SET password_hash = %s, temporary_until = NULL, updated_at = now() WHERE id = %s", (hashed, user["id"]))
        # Other browsers signed in as this member must sign in again
        conn.execute("DELETE FROM sessions WHERE user_id = %s AND token_hash <> %s", (user["id"], _token_hash(x_session)))
        conn.execute("DELETE FROM login_attempts WHERE lower(login) = %s", (key,))
        audit(conn, user["login"], "password.change", {})
    return {}


# ---- Member management (administrators) ----

class NewMember(BaseModel):
    login: str = Field(max_length=200)
    display_name: str = Field("", max_length=100, pattern=TEXT)
    role: Role = "viewer"


class MemberEdit(BaseModel):
    display_name: str = Field("", max_length=100, pattern=TEXT)
    role: Role
    disabled: bool = False


def _member(conn, member_id: int) -> dict:
    row = conn.execute(f"SELECT {COLUMNS} FROM users WHERE id = %s", (member_id,)).fetchone()
    if not row:
        raise HTTPException(404, msg("member.not_found"))
    return row


def _issue(conn, member_id: int) -> dict:
    """New initial password: it must be changed at the next sign-in, and every session of the member ends."""
    password = temporary_password()
    until = conn.execute("""UPDATE users SET password_hash = %s, temporary_until = now() + %s, updated_at = now()
                            WHERE id = %s RETURNING temporary_until""", (hash_password(password), TEMPORARY, member_id)).fetchone()
    conn.execute("DELETE FROM sessions WHERE user_id = %s", (member_id,))
    return {"password": password, "expires_at": until["temporary_until"]}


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
    if auth_mode() == "iap" and "@" not in name:
        raise HTTPException(422, msg("member.email_required"))
    with pool.connection() as conn:
        if conn.execute("SELECT 1 FROM users WHERE lower(login) = lower(%s)", (name,)).fetchone():
            raise HTTPException(409, msg("member.taken", name))
        try:
            row = conn.execute("INSERT INTO users (login, display_name, role, created_by) VALUES (%s, %s, %s, %s) RETURNING id",
                               (name, body.display_name.strip(), body.role, me["login"])).fetchone()
        except UniqueViolation:  # Added by another administrator at the same moment
            raise HTTPException(409, msg("member.taken", name)) from None
        issued = _issue(conn, row["id"]) if auth_mode() != "iap" else {"password": None, "expires_at": None}
        audit(conn, me["login"], "member.create", {"login": name, "role": body.role})
        return {"member": _member(conn, row["id"]), **issued}


@router.put("/api/members/{member_id}")
def edit_member(member_id: int, body: MemberEdit, me: dict = Depends(_admin_user)):
    with pool.connection() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(72002)")  # Two admins demoting each other at once
        before = _member(conn, member_id)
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
    with pool.connection() as conn:
        member = _member(conn, member_id)
        if member_id == me["id"]:
            raise HTTPException(409, msg("member.self"))
        issued = _issue(conn, member_id)
        audit(conn, me["login"], "member.password_reset", {"login": member["login"]})
        return {"member": _member(conn, member_id), **issued}


@router.delete("/api/members/{member_id}")
def delete_member(member_id: int, me: dict = Depends(_admin_user)):
    with pool.connection() as conn:
        member = _member(conn, member_id)
        if member_id == me["id"]:
            raise HTTPException(409, msg("member.self"))
        if member["disabled_at"] is None:
            raise HTTPException(409, msg("member.disable_first"))
        conn.execute("DELETE FROM users WHERE id = %s", (member_id,))
        audit(conn, me["login"], "member.delete", {"login": member["login"], "role": member["role"]})
    return {"deleted": 1}


# ---- Recovery from the command line: scripts/reset-password.sh ID ----

def reset_from_cli(name: str) -> str:
    """Issue a new initial password without signing in, e.g. when the only administrator is locked out or forgot theirs."""
    if auth_mode() == "iap":
        sys.exit(t("auth.local_only"))
    pool.open(wait=True, timeout=30)
    with pool.connection() as conn:
        member = conn.execute(f"SELECT {COLUMNS} FROM users WHERE lower(login) = lower(%s)", (name.strip(),)).fetchone()
        if not member:
            sys.exit(t("member.not_found"))
        issued = _issue(conn, member["id"])
        conn.execute("DELETE FROM login_attempts WHERE lower(login) = %s", (_key(member["login"]),))
        audit(conn, "command line", "member.password_reset", {"login": member["login"]})
    note = t("member.cli_disabled") if member["disabled_at"] else ""
    return "\n".join(filter(None, [t("member.cli_issued", member["login"], issued["password"], TEMPORARY.days), note]))


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "reset" or not sys.argv[2].strip():
        sys.exit(t("member.cli_usage"))
    print(reset_from_cli(sys.argv[2]))
