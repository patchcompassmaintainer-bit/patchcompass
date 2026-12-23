import logging
from pathlib import Path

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


def startup() -> None:
    from .catalog import load_catalog

    pool.open(wait=True, timeout=60)
    migrate()
    load_catalog()
