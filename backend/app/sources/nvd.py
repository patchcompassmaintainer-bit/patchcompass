"""NVD API 2.0. Searches by CPE, keyword, and vendor per product, also catching CVEs without CPEs."""

import logging
import re
import threading
import time
from datetime import UTC, datetime, timedelta

from psycopg.types.json import Jsonb

from ..config import settings
from ..db import pool
from ..i18n import msg
from ..service import lock_writes, recompute
from .http import client, get

log = logging.getLogger(__name__)
URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
FULL_EVERY = timedelta(days=7)      # Periodically apply unlinks, which deltas don't reveal
SYNC_EVERY = timedelta(minutes=100)  # Shorter than the worker interval (2 hours) so it doesn't run only every other time
OVERLAP = timedelta(hours=1)


_turn = threading.Lock()


def pace() -> None:
    """Public rate limit: 5 per 30 seconds (50 with an API key). Scheduled fetches and UI searches share it."""
    with _turn:
        time.sleep(0.7 if settings.nvd_api_key else 6.2)


def headers() -> dict:
    return {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}


def split_cpe(name: str) -> list[str]:
    return re.split(r"(?<!\\):", name)


def due_products(conn) -> list[dict]:
    """Prioritize installed products; skip unused catalog products."""
    return conn.execute(
        """SELECT p.* FROM products p
           WHERE EXISTS (SELECT 1 FROM installations i WHERE i.product_id = p.id)
             AND (p.nvd_synced_at IS NULL OR p.nvd_synced_at < %s)
           ORDER BY p.nvd_synced_at NULLS FIRST, p.id""",
        (datetime.now(UTC) - SYNC_EVERY,),
    ).fetchall()


def sync() -> tuple[int, str]:
    with pool.connection() as conn:
        products = due_products(conn)
    total, failed = 0, []
    with client() as http:
        for product in products:
            try:
                total += sync_product(http, product)
            except Exception as e:  # One product failing doesn't stop the others
                log.exception("nvd: %s failed", product["slug"])
                failed.append(f"{product['slug']} ({type(e).__name__})")
    if failed:
        raise RuntimeError(msg("src.failed_products", ", ".join(failed)))
    return total, ", ".join(p["slug"] for p in products)


def sync_product(http, product: dict, learn=None) -> int:
    """learn collects vendor product names from CVEs found by CPE (used for products not in the catalog)."""
    started = datetime.now(UTC)
    last_full = product["nvd_full_synced_at"]
    full = last_full is None or product["nvd_synced_at"] is None or started - last_full > FULL_EVERY
    window = {}
    if not full:
        window = {"lastModStartDate": (product["nvd_synced_at"] - OVERLAP).isoformat(),
                  "lastModEndDate": started.isoformat()}

    cves: dict[str, dict] = {}
    for cpe in product["cpes"]:
        for c in _search(http, {"virtualMatchString": f"cpe:2.3:a:{cpe}", **window}):
            cves[c["id"]] = c
    if learn:
        names = sorted({*product["cna_products"], *learn(list(cves.values()), product["cpes"])})
        if names != product["cna_products"]:  # Search past CVEs too for newly learned product names
            product["cna_products"], window = names, {}
    if product["keyword"]:
        for c in _search(http, {"keywordSearch": product["keyword"], "keywordExactMatch": "", **window}):
            if mentions(c, product):
                cves[c["id"]] = c
    for source in product["cna_sources"]:
        for c in _search(http, {"sourceIdentifier": source, **window}):
            if mentions(c, product):
                cves[c["id"]] = c
    rejected = [i for i, c in cves.items() if c.get("vulnStatus") == "Rejected"]
    rows = [_row(c) for i, c in cves.items() if i not in rejected]

    with pool.connection() as conn, conn.cursor() as cur:
        if full and not rows and conn.execute("SELECT 1 FROM product_vulnerabilities WHERE product_id = %s AND via = 'nvd' LIMIT 1",
                                              (product["id"],)).fetchone():
            raise ValueError(msg("src.nvd_empty"))  # Don't delete existing links on a transient error
        lock_writes(conn)
        now = conn.execute("SELECT cpes FROM products WHERE id = %s", (product["id"],)).fetchone()
        if not now or now["cpes"] != product["cpes"]:
            return 0  # Identifier changed during fetch. Leave it to the next fetch
        cur.executemany(UPSERT, rows)
        cur.executemany("""INSERT INTO product_vulnerabilities (product_id, cve_id) VALUES (%s, %s)
                           ON CONFLICT (product_id, cve_id) DO UPDATE SET via = 'nvd'""",
                        [(product["id"], r["cve_id"]) for r in rows])
        if full:
            cur.execute("DELETE FROM product_vulnerabilities WHERE product_id = %s AND via = 'nvd' AND NOT cve_id = ANY(%s)",
                        (product["id"], [r["cve_id"] for r in rows]))
        reject(conn, rejected)
        cur.execute(
            """UPDATE products SET nvd_synced_at = %s, cna_products = %s,
                 nvd_full_synced_at = CASE WHEN %s THEN %s ELSE nvd_full_synced_at END WHERE id = %s""",
            (started, product["cna_products"], full, started, product["id"]))
        recompute(conn, product["id"])
    return len(rows)


def reject(conn, cve_ids: list[str]) -> None:
    """Remove rejected CVEs. Record the rejection; don't relink even if OS data still has them."""
    conn.execute("DELETE FROM product_vulnerabilities WHERE cve_id = ANY(%s)", (cve_ids,))
    conn.execute("UPDATE vulnerabilities SET nvd_status = 'Rejected', fetched_at = now() WHERE cve_id = ANY(%s)", (cve_ids,))


def fetch_cve(http, cve_id: str) -> dict | None:
    """Fetch one and make a row to save. None if not in NVD. nvd_status tells if rejected."""
    return next((_row(c) for c in _search(http, {"cveId": cve_id})), None)


def _search(http, params: dict):
    start = 0
    while True:
        pace()
        data = get(http, URL, params={**params, "resultsPerPage": PAGE, "startIndex": start},
                   headers=headers()).json()
        yield from (v["cve"] for v in data["vulnerabilities"])
        start += data["resultsPerPage"]
        if start >= data["totalResults"]:
            return
        if not data["vulnerabilities"]:
            raise ValueError(msg("src.nvd_cut"))


def mentions(cve: dict, product: dict) -> bool:
    """Exclude unrelated CVEs that only mention the name in the description (plugins, etc.)."""
    names = {n.lower() for n in product["cna_products"]}
    for src in cve.get("affected", []):
        for a in src.get("affectedData", []):
            name = (a.get("product") or "").strip().lower()
            if name in names or f"{(a.get('vendor') or '').strip().lower()}|{name}" in names:
                return True
    return False


def pick_cvss(metrics: dict) -> dict | None:
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        if items := metrics.get(key):
            return sorted(items, key=lambda m: m.get("type") != "Primary")[0]["cvssData"]
    return None


def _row(c: dict) -> dict:
    cvss = pick_cvss(c.get("metrics", {})) or {}
    refs = [{"url": r["url"], "tags": r.get("tags", [])} for r in c.get("references", [])
            if r["url"].startswith(("https://", "http://"))]
    unique = list({r["url"]: r for r in refs}.values())
    return {
        "cve_id": c["id"], "published": c["published"] + "Z", "modified": c["lastModified"] + "Z",
        "nvd_status": c.get("vulnStatus"),
        "description": next((d["value"] for d in c["descriptions"] if d["lang"] == "en"), ""),
        "cvss_score": cvss.get("baseScore"), "cvss_version": cvss.get("version"),
        "cvss_vector": cvss.get("vectorString"), "refs": Jsonb(unique),
        "configurations": Jsonb(c.get("configurations", [])), "affected": Jsonb(c.get("affected", [])),
    }


_COLS = ["cve_id", "published", "modified", "nvd_status", "description", "cvss_score", "cvss_version",
         "cvss_vector", "refs", "configurations", "affected"]
UPSERT = f"""
INSERT INTO vulnerabilities ({", ".join(_COLS)}) VALUES ({", ".join(f"%({c})s" for c in _COLS)})
ON CONFLICT (cve_id) DO UPDATE SET fetched_at = now(), {", ".join(f"{c} = EXCLUDED.{c}" for c in _COLS[1:])}
"""
