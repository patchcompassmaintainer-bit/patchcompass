"""Library vulnerabilities from OSV (https://osv.dev). Only package names and versions (purl) are sent.

querybatch finds matching record ids per version; only changed records are refetched via /v1/vulns/{id}.
"""

import logging
import re
from concurrent.futures import ThreadPoolExecutor

from psycopg.types.json import Jsonb

from .. import apps
from ..db import pool
from ..i18n import join, msg
from ..packages import cvss3_score
from .http import client, get, send

log = logging.getLogger(__name__)
QUERY_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{}"
BATCH = 1000          # querybatch limit
WORKERS = 4           # Parallel record fetches
STALE = "100 minutes"  # Shorter than the worker interval (2 hours) so it doesn't run only every other time
ROUNDS = 5            # Max times to recheck recommended versions with OSV


def due(conn, only_new: bool = False) -> list[dict]:
    return conn.execute(
        """SELECT DISTINCT c.purl, c.package, c.version FROM app_components c LEFT JOIN osv_queries q ON q.purl = c.purl
           WHERE c.ecosystem <> '' AND (q.purl IS NULL OR (NOT %s AND q.queried_at < now() - %s::interval))
           ORDER BY c.purl""", (only_new, STALE)).fetchall()


def has_new(conn) -> bool:
    return conn.execute("""SELECT EXISTS (SELECT 1 FROM app_components c LEFT JOIN osv_queries q ON q.purl = c.purl
                           WHERE c.ecosystem <> '' AND q.purl IS NULL) AS x""").fetchone()["x"]


def sync(only_new: bool = False) -> tuple[int, str]:
    """only_new checks only just-imported components (shortcut to avoid making the UI wait)."""
    with pool.connection() as conn:
        targets = due(conn, only_new)
    failed: list[str] = []
    with client() as http:
        count = query(http, targets, failed)
        for _ in range(ROUNDS):
            with pool.connection() as conn:
                pending = apps.recompute(conn)
            if not pending:
                break
            query(http, [{"purl": p, "package": pkg, "version": v} for p, pkg, v in sorted(pending)], failed)
    if failed:
        raise RuntimeError(msg("src.failed", join(sorted(set(failed)))))
    return count, msg("src.versions", len(targets))


def query(http, targets: list[dict], failed: list[str]) -> int:
    """Save records; save query results only for versions with all records (missing ones retry next time)."""
    count = 0
    for i in range(0, len(targets), BATCH):
        chunk = targets[i:i + BATCH]
        try:
            results = _querybatch(http, [t["purl"] for t in chunk])
        except Exception as e:
            log.exception("osv querybatch failed")
            failed.append(f"querybatch ({type(e).__name__})")
            continue
        listed = {v["id"]: v.get("modified", "") for vulns in results for v in vulns}
        with pool.connection() as conn:
            known = {r["id"]: r["modified"] for r in conn.execute("SELECT id, modified FROM osv_vulns WHERE id = ANY(%s)", (list(listed),))}
        todo = sorted(i for i, m in listed.items() if known.get(i) != m)
        with ThreadPoolExecutor(WORKERS) as pool_:
            fetched = list(pool_.map(lambda vid: _fetch(http, vid), todo))
        rows = []
        for vid, rec in zip(todo, fetched, strict=True):
            if isinstance(rec, Exception):
                failed.append(f"{vid} ({type(rec).__name__})")
            else:
                rows.append(record_row(rec, listed[vid]))
        have = set(known) | {r["id"] for r in rows}
        done = [(t["purl"], t["package"], t["version"], [v["id"] for v in vulns]) for t, vulns in zip(chunk, results, strict=True)
                if all(v["id"] in have for v in vulns)]
        with pool.connection() as conn, conn.cursor() as cur:
            cur.executemany(UPSERT, rows)
            cur.executemany("""INSERT INTO osv_queries (purl, package, version, vuln_ids) VALUES (%s, %s, %s, %s)
                               ON CONFLICT (purl) DO UPDATE SET vuln_ids = EXCLUDED.vuln_ids, queried_at = now()""", done)
        count += len(rows)
    return count


def _querybatch(http, purls: list[str]) -> list[list[dict]]:
    """Matching records per purl ({id, modified}). For versions with many, page through to collect all."""
    out: list[list[dict]] = [[] for _ in purls]
    pending = {i: None for i in range(len(purls))}
    while pending:
        idx = sorted(pending)
        body = {"queries": [{"package": {"purl": purls[i]}} | ({"page_token": pending[i]} if pending[i] else {}) for i in idx]}
        results = send(http, "POST", QUERY_URL, json=body).json().get("results", [])
        if len(results) != len(idx):
            raise ValueError(msg("src.osv_cut"))
        pending = {}
        for i, res in zip(idx, results, strict=True):
            out[i] += res.get("vulns") or []
            if res.get("next_page_token"):
                pending[i] = res["next_page_token"]
    return out


def _fetch(http, vid: str) -> dict | Exception:
    try:
        return get(http, VULN_URL.format(vid)).json()
    except Exception as e:  # One failure doesn't stop the others
        return e


def record_row(rec: dict, modified: str) -> dict:
    aliases = [a for a in rec.get("aliases") or [] if isinstance(a, str)]
    cves = sorted({a for a in [rec["id"], *aliases] if re.fullmatch(r"CVE-\d{4}-\d{4,}", a)})
    vectors = {s.get("type"): s.get("score", "") for s in rec.get("severity") or [] if isinstance(s, dict)}
    vector = vectors.get("CVSS_V3") or vectors.get("CVSS_V4")
    summary = rec.get("summary") or (rec.get("details") or "").strip().split("\n")[0]
    return {"id": rec["id"], "modified": modified, "published": rec.get("published"), "withdrawn": rec.get("withdrawn"),
            "aliases": aliases, "cve_ids": cves, "summary": summary[:500],
            "severity": (rec.get("database_specific") or {}).get("severity"),
            "cvss_score": cvss3_score(vector) if vector else None, "cvss_vector": vector,
            "affected": Jsonb(rec.get("affected") or [])}


_COLS = ["id", "modified", "published", "withdrawn", "aliases", "cve_ids", "summary", "severity", "cvss_score", "cvss_vector", "affected"]
UPSERT = f"""
INSERT INTO osv_vulns ({", ".join(_COLS)}) VALUES ({", ".join(f"%({c})s" for c in _COLS)})
ON CONFLICT (id) DO UPDATE SET fetched_at = now(), {", ".join(f"{c} = EXCLUDED.{c}" for c in _COLS[1:])}
"""
