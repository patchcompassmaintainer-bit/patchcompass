"""Scheduled jobs.

python -m app.worker         run continuously (for Docker Compose)
python -m app.worker --once  run only due jobs, then exit (for cron / Cloud Run Jobs)
"""

import logging
import sys
import threading
import time
from datetime import timedelta

from . import lookup, members
from .config import settings
from .db import LOOKUP_LOCK, WORKER_LOCK, pool, startup
from .i18n import error
from .notify import notify_new_findings
from .service import recompute_all
from .sources import cvelist, distro, feeds, nvd, osv

log = logging.getLogger("worker")
RETRY_AFTER = timedelta(minutes=10)

# Load KEV / EPSS first so NVD ingest assigns correct priority
SOURCES = {
    "kev": (feeds.sync_kev, timedelta(hours=1)),
    "epss": (feeds.sync_epss, timedelta(hours=24)),
    "eol": (feeds.sync_eol, timedelta(hours=24)),
    "jvn": (feeds.sync_jvn, timedelta(hours=1)),
    # Optional. Before NVD, whose record replaces what this stores
    **({"cve": (cvelist.sync, timedelta(minutes=10))} if settings.cve_list_sync else {}),
    "nvd": (nvd.sync, timedelta(hours=2)),
    "distro": (distro.sync, timedelta(hours=2)),  # Last, to look up CVEs found in NVD
    "osv": (osv.sync, timedelta(hours=2)),  # App libraries; independent of NVD
}


def _is_due(conn, name: str, interval: timedelta) -> bool:
    last = conn.execute(
        """SELECT ok, now() - started_at AS age FROM source_runs
           WHERE source = %s ORDER BY started_at DESC LIMIT 1""", (name,)).fetchone()
    if last is None:
        return True
    if not last["ok"]:
        return last["age"] > RETRY_AFTER
    return last["age"] > interval or (name == "nvd" and _has_unsynced(conn)) \
        or (name == "distro" and _has_new_distro_install(conn)) or (name == "osv" and osv.has_new(conn)) \
        or (name == "eol" and not conn.execute("SELECT 1 FROM eol_products LIMIT 1").fetchone())  # Build the list the first time


def _has_unsynced(conn) -> bool:
    return any(p["nvd_synced_at"] is None for p in nvd.due_products(conn))


def _has_new_distro_install(conn) -> bool:
    """Whether assets were registered or NVD ingested since the last fetch."""
    return conn.execute(
        """SELECT EXISTS (
             SELECT 1 FROM installations i JOIN assets a ON a.id = i.asset_id JOIN products p ON p.id = i.product_id
             WHERE i.install_type = 'distro' AND a.os <> ''
               AND greatest(i.updated_at, p.nvd_synced_at) >
                   (SELECT max(started_at) FROM source_runs WHERE source = 'distro')) AS due""").fetchone()["due"]


def run_source(name: str) -> None:
    with pool.connection() as conn:
        run_id = conn.execute("INSERT INTO source_runs (source) VALUES (%s) RETURNING id", (name,)).fetchone()["id"]
    try:
        items, message = SOURCES[name][0]()
        ok = True
        log.info("%s: %d items", name, items)
    except Exception as e:
        log.exception("%s failed", name)
        ok, items, message = False, None, error(e)
    with pool.connection() as conn:
        conn.execute("UPDATE source_runs SET finished_at = now(), ok = %s, items = %s, message = %s WHERE id = %s",
                     (ok, items, message, run_id))


def tick() -> None:
    forced = []
    with pool.connection() as lock_conn:  # Only one runs at a time even if started twice
        if not lock_conn.execute("SELECT pg_try_advisory_lock(%s) AS ok", (WORKER_LOCK,)).fetchone()["ok"]:
            return
        lock_conn.commit()
        try:
            with pool.connection() as conn:
                forced = conn.execute(
                    "UPDATE sync_requests SET handled_at = now() WHERE handled_at IS NULL RETURNING id").fetchall()
                if forced:
                    conn.execute("UPDATE products SET nvd_synced_at = nvd_synced_at - interval '1 day'")
                    conn.execute("UPDATE distro_fetches SET fetched_at = fetched_at - interval '1 day' WHERE source <> 'redhat'")
                    conn.execute("UPDATE osv_queries SET queried_at = queried_at - interval '1 day'")
            for name, (_, interval) in SOURCES.items():
                with pool.connection() as conn:
                    due = bool(forced) or _is_due(conn, name, interval)
                if due:
                    run_source(name)
            try:
                members.prune()
            except Exception:
                log.exception("pruning sign-in attempts and sessions failed")
            try:
                notify_new_findings()
            except Exception as e:  # URL is secret, so don't log the exception text
                log.error("slack notification failed: %s", type(e).__name__)
        finally:
            if forced:  # Record as done even on failure so the UI isn't stuck on "Updating"
                with pool.connection() as conn:
                    conn.execute("UPDATE sync_requests SET finished_at = now() WHERE id = ANY(%s)", ([r["id"] for r in forced],))
            lock_conn.execute("SELECT pg_advisory_unlock(%s)", (WORKER_LOCK,))


def serve_lookups() -> None:
    """Handles searches from the UI alongside the slow scheduled fetches."""
    while True:
        try:
            with pool.connection() as lock_conn:
                if lock_conn.execute("SELECT pg_try_advisory_lock(%s) AS ok", (LOOKUP_LOCK,)).fetchone()["ok"]:
                    lock_conn.commit()
                    try:
                        lookup.run_pending()
                        _new_components()
                    finally:
                        lock_conn.execute("SELECT pg_advisory_unlock(%s)", (LOOKUP_LOCK,))
        except Exception:
            log.exception("lookup failed")
        time.sleep(2)


_new_failed_at: float | None = None


def _new_components() -> None:
    """Checks newly imported libraries without waiting for the scheduled fetch. On failure, waits 10 min and leaves it to source_runs."""
    global _new_failed_at
    if _new_failed_at is not None and time.monotonic() - _new_failed_at < RETRY_AFTER.total_seconds():
        return
    with pool.connection() as conn:
        if not osv.has_new(conn):
            return
    try:
        osv.sync(only_new=True)
    except Exception:
        _new_failed_at = time.monotonic()
        log.exception("osv (new components) failed")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    startup()
    try:
        with pool.connection() as conn:
            recompute_all(conn)  # Apply matching-logic or due-date changes right after an update
    except Exception:  # Keep restarting so fetching and alerts don't stop
        log.exception("recompute at startup failed")
    if "--once" in sys.argv:
        lookup.run_pending()
        tick()
        return
    threading.Thread(target=serve_lookups, name="lookup", daemon=True).start()
    while True:
        try:
            tick()
        except Exception:
            log.exception("tick failed")
        time.sleep(15)


if __name__ == "__main__":
    main()
