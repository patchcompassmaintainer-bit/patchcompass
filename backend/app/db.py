import logging
from pathlib import Path

from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from .config import settings

log = logging.getLogger(__name__)
pool = ConnectionPool(settings.database_url, min_size=1, max_size=5, open=False, kwargs={"row_factory": dict_row})

MIGRATIONS = Path(__file__).parent.parent / "migrations"
# Advisory lock keys. All in this one place, so that two uses can never share a number by accident:
# a session lock held by the worker for minutes would block a transaction lock with the same key
MIGRATION_LOCK = 72001  # db.migrate
WORKER_LOCK = 72002     # worker.tick, held for a whole run
WRITE_LOCK = 72003      # service.lock_writes
LOOKUP_LOCK = 72004     # worker.serve_lookups
APP_LOCK = 72005        # apps
MEMBER_LOCK = 72006     # members: changes to who is an administrator

# The role the MCP HTTP server connects as: it can only read, and only the tables and views below. Every table and view is in
# exactly one of the two lists (a test checks it), so a new one is a decision, not a default
READER = "patchcompass_mcp"
READER_TABLES = (
    "products", "releases", "assets", "installations", "vulnerabilities", "product_vulnerabilities", "kev", "epss", "findings",
    "advisories", "source_runs", "sync_requests", "decisions", "distro_status", "distro_fetches", "os_releases", "lookups",
    "applications", "app_components", "osv_vulns", "osv_queries", "app_findings", "eol_products", "open_findings")
PRIVATE_TABLES = ("users", "sessions", "login_attempts", "audit_logs", "schema_migrations")


def audit(conn, actor: str, action: str, detail: dict) -> None:
    """Record who did what. Written in the same transaction as the change it describes."""
    conn.execute("INSERT INTO audit_logs (actor, action, detail) VALUES (%s, %s, %s)", (actor, action, Jsonb(detail)))


def migrate() -> None:
    """Apply pending migrations/*.sql in order. Concurrent process startup is handled with a lock."""
    with pool.connection() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (MIGRATION_LOCK,))
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY)")
        done = {r["name"] for r in conn.execute("SELECT name FROM schema_migrations")}
        for path in sorted(MIGRATIONS.glob("*.sql")):
            if path.name not in done:
                conn.execute(path.read_text())
                conn.execute("INSERT INTO schema_migrations VALUES (%s)", (path.name,))
                log.info("migration applied: %s", path.name)


def ensure_reader() -> None:
    """Create the read-only role, or bring its password and rights up to date. Does nothing unless MCP_DB_PASSWORD is set."""
    if not settings.mcp_db_password:
        return
    role = sql.Identifier(READER)
    with pool.connection() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (MIGRATION_LOCK,))
        verb = "ALTER" if conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (READER,)).fetchone() else "CREATE"
        conn.execute(sql.SQL("{} ROLE {} LOGIN CONNECTION LIMIT 5 PASSWORD {}").format(
            sql.SQL(verb), role, sql.Literal(settings.mcp_db_password)))
        conn.execute(sql.SQL("ALTER ROLE {} SET default_transaction_read_only = on").format(role))
        conn.execute(sql.SQL("ALTER ROLE {} SET statement_timeout = '20s'").format(role))
        conn.execute(sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(role))
        conn.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(role))
        conn.execute(sql.SQL("GRANT SELECT ON {} TO {}").format(sql.SQL(", ").join(map(sql.Identifier, READER_TABLES)), role))


def connect_as_reader() -> None:
    """Make this process's pool connect as the read-only role. Call before the pool is opened."""
    pool.conninfo = make_conninfo(settings.database_url, user=READER, password=settings.mcp_db_password)
    pool.resize(1, 3)  # The role may hold 5 connections; a small database has few to spare


def startup() -> None:
    from .catalog import load_catalog

    pool.open(wait=True, timeout=60)
    migrate()
    ensure_reader()
    load_catalog()
