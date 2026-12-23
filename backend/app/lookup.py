"""Look up any product. The worker makes the external requests; the API only registers requests and shows results."""

import logging
import re
from collections import Counter

from psycopg.types.json import Jsonb

from . import plan
from .db import pool
from .i18n import msg
from .service import beyond_known, judge, load_distro, load_vulns, lock_writes
from .sources import feeds, nvd
from .sources.http import client, get
from .versions import parse, target

log = logging.getLogger(__name__)
CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
EOL_LIST_URL = "https://endoflife.date/api/v1/products/"
CPE_LIMIT = 5000
MAX_CANDIDATES = 30
MAX_PENDING = 20
MAX_ITEMS = 200
CPE_PATTERN = re.compile(r"[a-z0-9][a-z0-9._+\-]*:[a-z0-9][a-z0-9._+\-]*")


class LookupRejected(Exception):
    pass


def normalize(q: str) -> str:
    return " ".join(q.lower().split())


def _key(s: str) -> str:
    return re.sub(r"[^a-z0-9+]", "", s.lower())


# ---- API side ----

def start(conn, q: str) -> str | None:
    """Return the slug for a catalog product. Otherwise, request a search of NVD's product list.

    A product added by search may only mean another candidate was chosen before, so don't move it automatically.
    """
    q = normalize(q)
    key = _key(q)
    if not key:
        raise LookupRejected(msg("lookup.alnum"))
    for p in conn.execute("SELECT slug, name, eol_slug FROM products WHERE origin = 'catalog' ORDER BY id").fetchall():
        if key in {_key(p["slug"]), _key(p["name"]), _key(p["eol_slug"] or "")}:
            refresh(conn, p["slug"])
            return p["slug"]
    _limit(conn)
    conn.execute("""INSERT INTO lookups (q) VALUES (%s) ON CONFLICT (q) DO UPDATE
                    SET requested_at = now(), finished_at = NULL, error = NULL
                    WHERE lookups.error IS NOT NULL OR lookups.finished_at < now() - interval '1 day'""", (q,))
    return None


def _limit(conn) -> None:
    n = conn.execute("""SELECT (SELECT count(*) FROM lookups WHERE finished_at IS NULL)
                             + (SELECT count(*) FROM products WHERE requested_at IS NOT NULL) AS n""").fetchone()["n"]
    if n >= MAX_PENDING:
        raise LookupRejected(msg("lookup.busy"))


def refresh(conn, slug: str) -> bool:
    """Request a fetch if the data is stale or the last attempt failed. False if there is no product."""
    conn.execute("""UPDATE products SET requested_at = now(), lookup_error = NULL
                    WHERE slug = %s AND requested_at IS NULL
                      AND (nvd_synced_at IS NULL OR nvd_synced_at < now() - interval '2 hours' OR lookup_error IS NOT NULL)""", (slug,))
    return bool(conn.execute("SELECT 1 FROM products WHERE slug = %s", (slug,)).fetchone())


def search_result(conn, q: str) -> dict:
    q = normalize(q)
    key = _key(q)
    known = [{"slug": p["slug"], "name": p["name"]} for p in conn.execute("SELECT slug, name FROM products ORDER BY name").fetchall()
             if key and (key in _key(p["name"]) or key in _key(p["slug"]))]
    row = conn.execute("SELECT * FROM lookups WHERE q = %s", (q,)).fetchone()
    state = "none" if not row else "searching" if not row["finished_at"] else "failed" if row["error"] else "done"
    return {"q": q, "state": state, "error": row and row["error"], "products": known,
            "candidates": row["candidates"] if state == "done" else [], "truncated": bool(row and row["truncated"])}


def select(conn, cpes: list[str]) -> str:
    """Create a product from the chosen CPE. If a product with the same CPE exists, use it."""
    cpes = list(dict.fromkeys(cpes))
    if not cpes or not all(CPE_PATTERN.fullmatch(c) for c in cpes):
        raise LookupRejected(msg("lookup.reselect"))
    offered = {c["cpe"] for r in conn.execute("SELECT candidates FROM lookups WHERE finished_at IS NOT NULL").fetchall()
               for c in r["candidates"]}
    if not set(cpes) <= offered:  # Reject identifiers that aren't in the search results
        raise LookupRejected(msg("lookup.expired"))
    lock_writes(conn)
    if p := conn.execute("SELECT slug FROM products WHERE cpes @> %s::text[] ORDER BY origin, id LIMIT 1", (cpes,)).fetchone():
        refresh(conn, p["slug"])
        return p["slug"]
    _limit(conn)
    if p := conn.execute("SELECT slug, cpes FROM products WHERE origin = 'user' AND %s = ANY(cpes) ORDER BY id LIMIT 1",
                         (cpes[0],)).fetchone():  # Refetch when another vendor alias is chosen additionally
        conn.execute("""UPDATE products SET cpes = %s, nvd_synced_at = NULL, nvd_full_synced_at = NULL, requested_at = now(),
                          lookup_error = NULL WHERE slug = %s""",
                     (list(dict.fromkeys([*p["cpes"], *cpes])), p["slug"]))
        return p["slug"]
    return _create(conn, cpes)


def _create(conn, cpes: list[str], label: str | None = None, eol_slug: str | None = None) -> str:
    vendor, product = cpes[0].split(":")
    taken = {r["slug"] for r in conn.execute("SELECT slug FROM products").fetchall()}
    base = re.sub(r"[^a-z0-9]+", "-", eol_slug or product).strip("-") or "product"
    full = re.sub(r"[^a-z0-9]+", "-", f"{vendor}-{product}").strip("-")
    slug = next(s for s in (base, full, *(f"{full}-{n}" for n in range(2, 1000))) if s not in taken)
    conn.execute(
        """INSERT INTO products (slug, name, cpes, cna_products, keyword, eol_slug, origin, requested_at)
           VALUES (%s, %s, %s, %s, %s, %s, 'user', now())""",
        (slug, label or _label(vendor, product), cpes, sorted({f"{v}|{_words(p)}" for v, p in (c.split(":") for c in cpes)}),
         _words(product), eol_slug))
    return slug


# ---- Choose from the endoflife.date list ----

def directory(conn, category: str = "", q: str = "") -> dict:
    """List of products not in the catalog. Products already added get their slug."""
    rows = conn.execute(
        """SELECT e.name, e.label, e.category, e.aliases, e.cpes, e.latest, e.latest_date, e.supported, e.link,
                  (SELECT p.slug FROM products p WHERE p.origin = 'user' AND (p.eol_slug = e.name OR p.cpes && e.cpes)
                   ORDER BY p.id LIMIT 1) AS product
           FROM eol_products e
           WHERE NOT EXISTS (SELECT 1 FROM products p WHERE p.origin = 'catalog' AND (p.eol_slug = e.name OR p.cpes && e.cpes))
           ORDER BY lower(e.label)""").fetchall()
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["category"]] = counts.get(r["category"], 0) + 1
    key = _key(q)
    items = [r for r in rows if (not category or r["category"] == category)
             and (not key or any(key in _key(n) for n in (r["label"], r["name"], *r["aliases"])))]
    updated = conn.execute("SELECT max(fetched_at) AS at FROM eol_products").fetchone()["at"]
    return {"updated_at": updated, "total": len(rows), "categories": [{"name": k, "count": v} for k, v in sorted(counts.items())],
            "items": items}


def from_eol(conn, name: str) -> dict:
    """A product chosen from the list. If its identifier is known, create it and start fetching; otherwise send it to search."""
    e = conn.execute("SELECT * FROM eol_products WHERE name = %s", (name,)).fetchone()
    if not e:
        raise LookupRejected(msg("lookup.not_listed"))
    lock_writes(conn)
    if p := conn.execute("""SELECT slug FROM products WHERE eol_slug = %s OR cpes && %s::text[]
                            ORDER BY origin, id LIMIT 1""", (name, e["cpes"])).fetchone():
        refresh(conn, p["slug"])
        return {"slug": p["slug"], "q": None}
    cpes = [c for c in e["cpes"] if CPE_PATTERN.fullmatch(c)]
    if not cpes:
        return {"slug": None, "q": e["label"]}
    _limit(conn)
    return {"slug": _create(conn, cpes, e["label"], name), "q": None}


# Runtimes installed and run on servers aren't treated as components, even with a package manager identifier
RUNTIMES = {"bun", "deno", "dotnet", "dotnetfx", "nodejs"}
PACKAGE_PURL = re.compile(r"pkg:(npm|pypi|maven|gem|composer|nuget|cargo|golang|hex|pub)/")


def is_library(p: dict) -> bool:
    """endoflife.date category is framework and it's distributed as a package such as npm (Next.js, React, Django, etc.)."""
    return p.get("category") == "framework" and p.get("name") not in RUNTIMES \
        and any(PACKAGE_PURL.match(str(i.get("id", ""))) for i in p.get("identifiers") or [])


def save_directory(conn, products: list[dict]) -> int:
    """Save the result of endoflife.date's /products/full."""
    rows = []
    for p in products:
        cpes = []
        for i in p.get("identifiers") or []:
            if i.get("type") == "cpe" and (m := re.match(r"cpe:(?:2\.3:|/)a:([^:]+):([^:]+)", str(i.get("id", "")).lower())):
                cpes.append(f"{m[1]}:{m[2]}")
        releases = p.get("releases") or []
        latest = next((r.get("latest") or {} for r in releases if r.get("latest")), {})
        rows.append((p["name"], p.get("label") or p["name"], p.get("category") or "", p.get("aliases") or [],
                     [c for c in dict.fromkeys(cpes) if CPE_PATTERN.fullmatch(c)], latest.get("name"), latest.get("date"),
                     any(not r.get("isEol") for r in releases), (p.get("links") or {}).get("html"), is_library(p)))
    if not rows:
        raise ValueError("endoflife.date returned no products")
    with conn.cursor() as cur:
        cur.execute("DELETE FROM eol_products")
        cur.executemany("""INSERT INTO eol_products (name, label, category, aliases, cpes, latest, latest_date, supported, link, library)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (name) DO NOTHING""", rows)
    return len(rows)


def _words(s: str) -> str:
    return s.replace("_", " ")


def _label(vendor: str, product: str) -> str:
    name = _words(product)
    return name if _key(vendor) in _key(product) else f"{name} ({_words(vendor)})"


def detail(conn, slug: str, version: str) -> dict | None:
    p = conn.execute("SELECT * FROM products WHERE slug = %s", (slug,)).fetchone()
    if not p:
        return None
    releases = conn.execute("""SELECT cycle, release_date, latest, latest_date, is_eol, eol_date, link FROM releases
                               WHERE product_id = %s ORDER BY position""", (p["id"],)).fetchall()
    synced = p["nvd_synced_at"]
    state = "fetching" if p["requested_at"] else "failed" if p["lookup_error"] else "ready" if synced else "none"
    version = version.strip()
    library = bool(conn.execute("SELECT 1 FROM eol_products WHERE name = %s AND library", (p["eol_slug"],)).fetchone())
    out = {"slug": slug, "name": p["name"], "origin": p["origin"], "library": library,
           "state": state, "error": p["lookup_error"], "data_as_of": synced,
           "cpes": p["cpes"], "releases": releases[:30], "has_releases": bool(releases), "version": version or None,
           "version_ok": not version or parse(target(version, "upstream", p.get("version_scheme") or "")) is not None,
           "plan": None, "version_warning": None, "total": 0, "affected": 0, "unknown": 0, "items": []}
    if not synced:
        return out
    vulns = [v for v in load_vulns(conn, p["id"]) if v["via"] != "distro"]
    if version and out["version_ok"]:
        inst = {"asset": "", "owner": "", "environment": "", "internet_facing": False, "os": "",
                "version": version, "install_type": "upstream"}
        os_data = load_distro(conn, p, [])
        out["plan"] = plan.installation(p, inst, releases, lambda i, v: judge(p, vulns, os_data, i | {"version": v}))
        rows = judge(p, vulns, os_data, inst)
        latest = os_data.latest(vulns)
        out["version_warning"] = latest if beyond_known(p, version, "upstream", latest) else None
        rank = list(plan.PRIORITIES)
        rows.sort(key=lambda r: r["cve"], reverse=True)
        rows.sort(key=lambda r: (r["status"] != "affected", rank.index(r["priority"])))
        out["affected"] = sum(r["status"] == "affected" for r in rows)
        out["unknown"] = len(rows) - out["affected"]
    else:
        rows = [{"cve": v["cve_id"], "status": "known", "priority": None, "reason": None, "fixed": None}
                for v in sorted(vulns, key=lambda v: (v["in_kev"], v["published"]), reverse=True)]
    out["total"] = len(rows)
    rows = rows[:MAX_ITEMS]
    info = {r["cve_id"]: r for r in conn.execute(
        """SELECT v.cve_id, v.cvss_score::float, e.score AS epss, k.cve_id IS NOT NULL AS in_kev, v.published,
                  left(v.description, 400) AS description,
                  (SELECT title FROM advisories a WHERE a.cve_ids @> ARRAY[v.cve_id] ORDER BY cardinality(a.cve_ids) LIMIT 1) AS title_ja
           FROM vulnerabilities v LEFT JOIN epss e USING (cve_id) LEFT JOIN kev k USING (cve_id) WHERE v.cve_id = ANY(%s)""",
        ([r["cve"] for r in rows],)).fetchall()}
    keys = ("cvss_score", "epss", "in_kev", "published", "description", "title_ja")
    out["items"] = [{k: r[k] for k in ("cve", "status", "priority", "reason", "fixed")}
                    | {k: info[r["cve"]][k] for k in keys} for r in rows]
    return out


# ---- worker side ----

def run_pending() -> None:
    """Process requests oldest first. One failure doesn't stop the others."""
    with pool.connection() as conn:
        queries = conn.execute("SELECT q FROM lookups WHERE finished_at IS NULL ORDER BY requested_at").fetchall()
    with client() as http:
        for r in queries:
            found, truncated, error = [], False, None
            try:
                found, truncated = search(http, r["q"])
            except Exception as e:
                log.exception("lookup failed")
                error = msg("lookup.cpe_failed", type(e).__name__)
            with pool.connection() as conn:
                conn.execute("UPDATE lookups SET finished_at = now(), error = %s, truncated = %s, candidates = %s WHERE q = %s",
                             (error, truncated, Jsonb(found), r["q"]))
        with pool.connection() as conn:
            products = conn.execute("SELECT * FROM products WHERE requested_at IS NOT NULL ORDER BY requested_at").fetchall()
        for p in products:
            error = None
            try:
                _fetch(http, p)
            except Exception as e:
                log.exception("lookup: %s failed", p["slug"])
                error = msg("lookup.fetch_failed", type(e).__name__)
            with pool.connection() as conn:
                conn.execute("UPDATE products SET requested_at = NULL, lookup_error = %s WHERE id = %s AND requested_at = %s",
                             (error, p["id"], p["requested_at"]))


def search(http, q: str) -> tuple[list[dict], bool]:
    nvd.pace()
    data = get(http, CPE_URL, params={"keywordSearch": q, "resultsPerPage": CPE_LIMIT}, headers=nvd.headers()).json()
    return rank([p["cpe"]["cpeName"] for p in data["products"]], q), data["totalResults"] > len(data["products"])


def rank(names: list[str], q: str) -> list[dict]:
    """Put products whose name equals the search term first, then sort by number of listed versions, descending."""
    count = Counter(":".join(nvd.split_cpe(n)[3:5]).replace("\\", "") for n in names if n.startswith("cpe:2.3:a:"))
    key = _key(q)
    rows = []
    for cpe, versions in count.items():
        if not CPE_PATTERN.fullmatch(cpe):
            continue
        vendor, product = cpe.split(":")
        exact = key in {_key(product), _key(vendor + product)}
        rows.append({"cpe": cpe, "vendor": _words(vendor), "product": _words(product), "versions": versions, "exact": exact})
    rows.sort(key=lambda r: (not r["exact"], not _key(r["product"]).startswith(key), -r["versions"], r["cpe"]))
    return rows[:MAX_CANDIDATES]


def _fetch(http, p: dict) -> None:
    if p["origin"] == "user" and not p["eol_slug"]:
        try:
            listed = get(http, EOL_LIST_URL).json()["result"]
        except Exception:  # Vulnerabilities can be checked even without release data
            log.warning("lookup: endoflife.date is unavailable")
            listed = []
        if (slug := match_eol(listed, p["cpes"])) and _same_vendor(http, slug, p["cpes"]):
            p["eol_slug"] = slug
            with pool.connection() as conn:
                conn.execute("UPDATE products SET eol_slug = %s WHERE id = %s", (slug, p["id"]))
    if p["eol_slug"]:
        try:
            feeds.save_releases(http, p)
        except Exception:
            log.warning("lookup: releases of %s are unavailable", p["slug"])
    nvd.sync_product(http, p, learn_names if p["origin"] == "user" else None)


def match_eol(listed: list[dict], cpes: list[str]) -> str | None:
    wanted = {k for c in cpes for k in (_key(c.split(":")[1]), _key(c.replace(":", "")))}
    return next((e["name"] for e in listed if wanted & {_key(n) for n in (e["name"], e["label"], *e.get("aliases", []))}), None)


def _same_vendor(http, slug: str, cpes: list[str]) -> bool:
    """Also check the vendor, so release data of a different product with the same name (Cisco Unity vs. Unity) isn't used."""
    if any(_key(v) in _key(p) or _key(v) in _key(slug) for v, p in (c.split(":") for c in cpes)):
        return True
    try:
        ids = get(http, feeds.EOL_URL.format(slug)).json()["result"].get("identifiers") or []
    except Exception:
        return False
    return _listed_vendor(ids, cpes)


def link_eol(conn, listed: list[dict]) -> int:
    """Link added products not yet linked to endoflife.date, using the /products/full list (with identifiers)."""
    count = 0
    for p in conn.execute("SELECT id, cpes FROM products WHERE origin = 'user' AND eol_slug IS NULL").fetchall():
        slug = match_eol(listed, p["cpes"])
        entry = next((e for e in listed if e["name"] == slug), None)
        if entry and (any(_key(v) in _key(n) or _key(v) in _key(slug) for v, n in (c.split(":") for c in p["cpes"]))
                      or _listed_vendor(entry.get("identifiers") or [], p["cpes"])):
            conn.execute("UPDATE products SET eol_slug = %s WHERE id = %s", (slug, p["id"]))
            count += 1
    return count


def _listed_vendor(ids: list[dict], cpes: list[str]) -> bool:
    known = {str(i.get("id", "")).lower() for i in ids}
    # Without a CPE, treat it as the same product if the GitHub repo owner matches the vendor (Next.js is pkg:github/vercel/next.js)
    owners = {k.split("/")[1] for k in known if k.startswith("pkg:github/") and k.count("/") >= 2}
    return any(f"cpe:2.3:a:{c}" in known or f"cpe:/a:{c}" in known or c.split(":")[0] in owners for c in cpes)


def learn_names(cves: list[dict], cpes: list[str]) -> set[str]:
    """Collect the product names the vendor uses, as "vendor|product", from CVEs NVD has linked to this product."""
    wanted = {k for c in cpes for k in (_key(c.split(":")[1]), _key(c.replace(":", "")))}
    return {f"{a['vendor'].strip().lower()}|{a['product'].strip().lower()}" for c in cves for src in c.get("affected", [])
            for a in src.get("affectedData", []) if a.get("vendor") and a.get("product") and _key(a["product"]) in wanted}
