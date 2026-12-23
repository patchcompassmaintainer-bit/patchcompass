"""サーバーからの自動収集。

トークンは資産ごとに異なり、その資産の登録だけができる。漏れても、他の資産の書き換えや閲覧はできない。
  python -m app.ingest web-01   トークンを表示
"""

import hashlib
import hmac
import sys

from .config import settings
from .i18n import msg, t
from .service import lock_writes, parse_csv, recompute_assets, register


class IngestError(Exception):
    pass


def token_for(asset: str) -> str:
    return hmac.new(settings.ingest_secret.encode(), f"ingest:{asset}".encode(), hashlib.sha256).hexdigest()


def authorized(asset: str, token: str) -> bool:
    return bool(settings.ingest_secret and asset) and hmac.compare_digest(token_for(asset).encode(), token.encode())


def ingest(conn, asset: str, content: bytes) -> dict:
    """1台分の報告で、その資産の自動収集分を置き換える。手で登録したものは消さない。"""
    rows, errors = parse_csv(content)
    errors += [msg("ingest.asset", r["asset"]) for r in rows if r["asset"] != asset and not r["asset"].startswith(asset + "/")]
    if len({(r["asset"], r["product"]) for r in rows}) != len(rows):
        errors.append(msg("ingest.duplicate"))
    if errors:
        raise IngestError(errors[:20])
    if not rows:  # 収集の失敗を「何も入っていない」と取り違えて、既存の情報を消さない
        raise IngestError([msg("ingest.empty")])

    lock_writes(conn)
    parent = conn.execute("SELECT environment, owner, internet_facing FROM assets WHERE name = %s", (asset,)).fetchone()
    existing = {r["name"] for r in conn.execute("SELECT name FROM assets WHERE starts_with(name, %s || '/')", (asset,))}
    for row in rows:  # 同じサーバーなので、分けた資産を新しく作るときは外部公開などを引き継ぐ
        if parent and row["asset"] != asset and row["asset"] not in existing:
            for col, value in parent.items():
                if row[col] in ("", None):
                    row[col] = value
    before = _state(conn, asset)
    skipped = []
    for row in rows:
        old = before.get((row["asset"], row["product"]))
        if old and not old["collected"] and old["install_type"] == "upstream":  # 公式版として手で登録したものを優先する
            if (old["version"], old["install_type"]) != (row["version"], row["install_type"]):
                skipped.append(row["product"])
        elif not old or not _same(old, row):
            register(conn, row, collected=True)
    reported = {(r["asset"], r["product"]) for r in rows}
    gone = [old["id"] for key, old in before.items() if old["collected"] and key not in reported]
    conn.execute("DELETE FROM installations WHERE id = ANY(%s)", (gone,))
    conn.execute("""DELETE FROM assets a WHERE starts_with(a.name, %s || '/')
                    AND NOT EXISTS (SELECT 1 FROM installations WHERE asset_id = a.id)""", (asset,))
    after = _state(conn, asset)
    if changed := after != before:
        recompute_assets(conn, sorted({name for name, _ in after}))
    conn.execute("UPDATE assets SET reported_at = now() WHERE name = %s", (asset,))
    return {"products": len(rows), "changed": changed, "skipped": skipped}


def _state(conn, asset: str) -> dict:
    return {(r["asset"], r["product"]): r for r in conn.execute(
        """SELECT i.id, i.version, i.install_type, i.collected, a.name AS asset, a.os, a.environment, a.owner, a.internet_facing,
                  p.slug AS product
           FROM installations i JOIN assets a ON a.id = i.asset_id JOIN products p ON p.id = i.product_id
           WHERE a.name = %s OR starts_with(a.name, %s || '/')""", (asset, asset))}


def _same(old: dict, row: dict) -> bool:
    return old["collected"] and all(old[k] == row[k] for k in ("version", "install_type")) \
        and all(row[k] in ("", None, old[k]) for k in ("os", "environment", "owner", "internet_facing"))


if __name__ == "__main__":
    if len(sys.argv) != 2 or not sys.argv[1].strip():
        sys.exit(t("ingest.usage"))
    if not settings.ingest_secret:
        sys.exit(t("ingest.no_secret"))
    print(token_for(sys.argv[1].strip()))
