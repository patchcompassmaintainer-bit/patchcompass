"""定期処理。

python -m app.worker         常駐 (Docker Compose 向け)
python -m app.worker --once  期限の来た処理だけ実行して終了 (cron / Cloud Run Jobs 向け)
"""

import logging
import sys
import threading
import time
from datetime import timedelta

from . import lookup
from .db import pool, startup
from .i18n import error
from .notify import notify_new_findings
from .service import recompute_all
from .sources import distro, feeds, nvd, osv

log = logging.getLogger("worker")
WORKER_LOCK = 72002
LOOKUP_LOCK = 72004
RETRY_AFTER = timedelta(minutes=10)

# 先に KEV / EPSS を入れ、NVD 取り込み時に正しい優先度を付ける
SOURCES = {
    "kev": (feeds.sync_kev, timedelta(hours=1)),
    "epss": (feeds.sync_epss, timedelta(hours=24)),
    "eol": (feeds.sync_eol, timedelta(hours=24)),
    "jvn": (feeds.sync_jvn, timedelta(hours=1)),
    "nvd": (nvd.sync, timedelta(hours=2)),
    "distro": (distro.sync, timedelta(hours=2)),  # NVD で見つかった CVE を調べるため最後に置く
    "osv": (osv.sync, timedelta(hours=2)),  # アプリのライブラリ。NVD とは独立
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
        or (name == "eol" and not conn.execute("SELECT 1 FROM eol_products LIMIT 1").fetchone())  # 一覧を初めて作る


def _has_unsynced(conn) -> bool:
    return any(p["nvd_synced_at"] is None for p in nvd.due_products(conn))


def _has_new_distro_install(conn) -> bool:
    """前回の取得より後に、資産の登録か NVD の取り込みがあったか。"""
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
    with pool.connection() as lock_conn:  # 多重起動しても同時に走るのは1つだけ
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
                notify_new_findings()
            except Exception as e:  # URL は秘密情報なので例外本文は記録しない
                log.error("slack notification failed: %s", type(e).__name__)
        finally:
            if forced:  # 途中で失敗しても完了として記録し、画面が「更新中」のまま止まらないようにする
                with pool.connection() as conn:
                    conn.execute("UPDATE sync_requests SET finished_at = now() WHERE id = ANY(%s)", ([r["id"] for r in forced],))
            lock_conn.execute("SELECT pg_advisory_unlock(%s)", (WORKER_LOCK,))


def serve_lookups() -> None:
    """画面からの検索を、時間のかかる定期取得と並行して処理する。"""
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
    """取り込んだばかりのライブラリを、定期取得を待たずに調べる。失敗したら10分待ち、その間は定期取得 (source_runs) に任せる。"""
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
            recompute_all(conn)  # 照合ロジックや期限設定の変更を、更新直後に反映する
    except Exception:  # 起動を繰り返して、取得と通知まで止まるのを防ぐ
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
