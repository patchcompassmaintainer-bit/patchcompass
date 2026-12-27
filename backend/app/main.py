import logging
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, date, datetime, timedelta
from typing import Literal

from fastapi import Body, Depends, FastAPI, File, Form, Header, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__, apps, i18n, lookup, members, plan, sbom
from .config import settings
from .db import audit, pool, startup
from .distro import OS_KEYS
from .i18n import msg
from .ingest import IngestError, authorized, ingest
from .service import UnknownProduct, beyond_known, lock_writes, parse_csv, recompute_assets, register
from .validation import NO_CONTROL

MAX_CSV_BYTES = 2_000_000
MAX_SBOM_BYTES = 2_000_000  # Fits the web upload limit (3MB) and a typical upstream proxy limit


@asynccontextmanager
async def lifespan(_: FastAPI):
    # uvicorn configures only its own loggers; without this, "migration applied" and sign-in warnings never reach the logs
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if not settings.api_token:
        raise RuntimeError(i18n.t("api.token_required"))
    if settings.auth_mode not in ("local", "iap"):  # A typo must not silently select a mode the web is not using
        raise RuntimeError(i18n.t("api.auth_mode"))
    startup()
    members.bootstrap()
    members.ensure_demo()
    yield
    pool.close()


def authorize(x_api_token: str = Header("")) -> None:
    if not secrets.compare_digest(x_api_token.encode(), settings.api_token.encode()):
        raise HTTPException(401, "unauthorized")


class Response(JSONResponse):
    """Return messages (i18n.msg) in the language of the request's Accept-Language."""

    def render(self, content) -> bytes:
        return super().render(i18n.render(content))


class Language:
    """Japanese if Accept-Language starts with ja, else English. Kept in i18n.current until the response is built."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        token = i18n.current.set(i18n.normalize(dict(scope["headers"]).get(b"accept-language", b"").decode("latin-1")))
        try:
            await self.app(scope, receive, send)
        finally:
            i18n.current.reset(token)


app = FastAPI(title="PatchCompass API", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None,
              default_response_class=Response)
app.add_middleware(Language)


@app.exception_handler(StarletteHTTPException)
async def http_error(_, e: StarletteHTTPException) -> Response:
    return Response({"detail": e.detail}, status_code=e.status_code, headers=e.headers)


token_only = [Depends(authorize)]
# Every route needs the API token and a signed-in member; writes also check the role (members.editor / members.admin)
auth = [Depends(authorize), Depends(members.signed_in)]
app.include_router(members.router, dependencies=token_only)

MAX_ITEMS = 5000  # Max assets handled at once on a CVE page
# Count all in one query. Counting per installation gets extremely slow as assets grow
COUNT_JOIN = """
LEFT JOIN (
  SELECT installation_id, count(*) FILTER (WHERE status = 'affected') AS affected, count(*) FILTER (WHERE status = 'unknown') AS unknown
  FROM open_findings WHERE triage <> 'accepted' GROUP BY installation_id
) n ON n.installation_id = i.id
"""
# Release cycle the installed version belongs to (longest match)
CYCLE_JOIN = """
LEFT JOIN LATERAL (
  SELECT CASE WHEN (SELECT version_scheme FROM products WHERE id = i.product_id) IN ('java', 'openjdk')  -- read 1.8.0_392 and jdk-17.0.9
    THEN regexp_replace(regexp_replace(i.version, '^(jdk|jre|openjdk)?-?', ''), '^1\\.([5-8])\\.0[._]', '\\1u')
    ELSE regexp_replace(i.version, '^([0-9]+:|v)', '') END AS v
) iv ON true
LEFT JOIN LATERAL (
  SELECT r.* FROM releases r
  WHERE r.product_id = i.product_id
    AND i.install_type = 'upstream'  -- support for OS packages follows the OS
    AND (iv.v = r.cycle OR iv.v ~ ('^' || regexp_replace(r.cycle, '([.+])', '\\\\\\1', 'g') || '[^0-9]'))
  ORDER BY length(r.cycle) DESC LIMIT 1
) rel ON true
"""
PRIORITY_ORDER = "array_position(ARRAY['critical','high','medium','low'], f.priority)"


@app.get("/healthz")
def healthz():
    with pool.connection() as conn:
        conn.execute("SELECT 1")
    return {"ok": True, "version": __version__}


@app.get("/api/dashboard", dependencies=auth)
def dashboard():
    with pool.connection() as conn:
        counts = conn.execute(
            """SELECT
                 count(*) FILTER (WHERE active AND status = 'affected' AND priority = 'critical') AS critical,
                 count(*) FILTER (WHERE active AND status = 'affected' AND priority = 'high') AS high,
                 count(*) FILTER (WHERE active AND status = 'affected' AND priority = 'medium') AS medium,
                 count(*) FILTER (WHERE active AND status = 'affected' AND priority = 'low') AS low,
                 count(*) FILTER (WHERE active AND status = 'unknown') AS unknown,
                 count(*) FILTER (WHERE active AND status = 'affected' AND due_date < current_date) AS overdue,
                 count(*) FILTER (WHERE NOT active) AS accepted
               FROM (SELECT *, triage <> 'accepted' AS active FROM open_findings) f""").fetchone()
        silent = conn.execute(
            """SELECT name, reported_at FROM assets WHERE reported_at < now() - interval '7 days'
               ORDER BY reported_at LIMIT 50""").fetchall()
        inventory = conn.execute(
            """SELECT (SELECT count(*) FROM assets) AS assets,
                      (SELECT count(*) FROM installations) AS installations,
                      (SELECT count(*) FROM applications) AS applications,
                      (SELECT count(*) FROM app_findings WHERE resolved_at IS NULL AND status = 'affected') AS app_findings""").fetchone()
        unsynced = conn.execute(
            """SELECT p.name FROM products p WHERE p.nvd_synced_at IS NULL
               AND EXISTS (SELECT 1 FROM installations i WHERE i.product_id = p.id) ORDER BY p.name""").fetchall()
        eol = conn.execute(
            f"""SELECT a.name AS asset, p.name AS product, p.slug, i.version, rel.cycle, rel.eol_date, rel.is_eol
                FROM installations i JOIN assets a ON a.id = i.asset_id JOIN products p ON p.id = i.product_id
                {CYCLE_JOIN}
                WHERE i.install_type = 'upstream' AND (rel.is_eol OR rel.eol_date < current_date + 180)
                UNION ALL
                SELECT a.name, a.os, NULL, '', NULL, o.eol_date, o.is_eol
                FROM assets a JOIN os_releases o ON o.os = a.os WHERE o.is_eol OR o.eol_date < current_date + 180
                ORDER BY is_eol DESC, eol_date, asset LIMIT 50""").fetchall()
        sources = conn.execute(
            """SELECT s.source, last.ok, last.started_at, last.finished_at, last.message,
                 (SELECT max(finished_at) FROM source_runs r WHERE r.source = s.source AND r.ok) AS last_success
               FROM unnest(%s::text[]) WITH ORDINALITY AS s(source, n)
               LEFT JOIN LATERAL (SELECT * FROM source_runs r WHERE r.source = s.source
                                  ORDER BY started_at DESC LIMIT 1) last ON true
               ORDER BY s.n""", (["nvd", *_EARLY, "distro", "osv", "kev", "epss", "eol", "jvn"],)).fetchall()
        advisories = conn.execute(
            """WITH used AS MATERIALIZED (SELECT lower(name) AS name FROM products p
                                       WHERE EXISTS (SELECT 1 FROM installations i WHERE i.product_id = p.id)),
                    cves AS MATERIALIZED (SELECT COALESCE(array_agg(DISTINCT cve_id), '{}') AS ids FROM findings WHERE resolved_at IS NULL)
               SELECT source, title, link, published FROM advisories ad
               WHERE ad.cve_ids && (SELECT ids FROM cves)
                  OR EXISTS (SELECT 1 FROM used WHERE strpos(lower(ad.title), used.name) > 0)
               ORDER BY published DESC NULLS LAST LIMIT 10""").fetchall()
        progress = sync_progress(conn)
    return {"counts": counts, "inventory": inventory, "unsynced": [r["name"] for r in unsynced], "eol": eol,
            "sources": sources, "advisories": advisories, "silent": silent, "sync": progress}


_EARLY = ("cve",) if settings.cve_list_sync else ()  # The CVE List, read only when CVE_LIST_SYNC is set
SOURCES = ("kev", "epss", "eol", "jvn", *_EARLY, "nvd", "distro", "osv")  # Order the worker fetches in


def sync_progress(conn) -> dict:
    """State of the last refresh request. queued=waiting, running=fetching, done=finished, stalled=unfinished after 3 hours."""
    r = conn.execute("SELECT * FROM sync_requests ORDER BY id DESC LIMIT 1").fetchone()
    busy = conn.execute("""SELECT source FROM source_runs WHERE finished_at IS NULL AND started_at > now() - interval '3 hours'
                           ORDER BY started_at DESC LIMIT 1""").fetchone()
    out = {"state": "none", "requested_at": None, "started_at": None, "finished_at": None, "current": busy and busy["source"],
           "done": 0, "total": len(SOURCES), "failed": [], "added": 0}
    if not r:
        return out
    out |= {"requested_at": r["requested_at"], "started_at": r["handled_at"], "finished_at": r["finished_at"]}
    if not r["handled_at"]:
        return out | {"state": "queued"}
    runs = conn.execute(
        """SELECT DISTINCT ON (source) source, ok FROM source_runs
           WHERE started_at >= %s AND (%s::timestamptz IS NULL OR started_at <= %s) ORDER BY source, started_at DESC""",
        (r["handled_at"], r["finished_at"], r["finished_at"])).fetchall()
    added = conn.execute("""SELECT count(*) AS n FROM open_findings WHERE status = 'affected' AND triage <> 'accepted'
                            AND first_seen >= %s""", (r["handled_at"],)).fetchone()["n"]
    state = "done" if r["finished_at"] else "running" if r["handled_at"] > datetime.now(UTC) - timedelta(hours=3) else "stalled"
    return out | {"state": state, "done": sum(x["ok"] is not None for x in runs), "added": added,
                  "failed": [x["source"] for x in runs if x["ok"] is False]}


@app.get("/api/settings", dependencies=auth)
def app_settings():
    """Settings used for on-screen explanations. No secrets."""
    return {"sla_days": settings.sla_days}


@app.get("/api/findings", dependencies=auth)
def findings(status: Literal["affected", "unknown", "all"] = "affected",
             priority: Literal["", "critical", "high", "medium", "low"] = "",
             product: str = "", asset: str = "", cve: str = "", overdue: bool = False,
             triage: Literal["active", "open", "in_progress", "accepted", "all"] = "active",
             page: int = 1, size: int = 50):
    size, page = min(max(size, 1), MAX_ITEMS), max(page, 1)
    params = {"status": status, "priority": priority, "product": product, "asset": asset, "cve": cve,
              "overdue": overdue, "triage": triage, "limit": size, "offset": (page - 1) * size}
    with pool.connection() as conn:
        rows = conn.execute(
            f"""SELECT f.id, f.triage, f.reopened, f.decision_reason, f.decision_until, f.decided_by,
                       f.cve_id, f.status, f.priority, f.reason, f.source, f.fixed_version, f.due_date, f.first_seen,
                       f.due_date < current_date AS overdue,
                       a.name AS asset, a.internet_facing, p.name AS product, p.slug AS product_slug,
                       i.version, i.install_type, v.cvss_score::float, v.cvss_version, e.score AS epss,
                       k.cve_id IS NOT NULL AS in_kev, v.description,
                       (SELECT ad.title FROM advisories ad WHERE ad.cve_ids @> ARRAY[f.cve_id]
                        ORDER BY cardinality(ad.cve_ids) LIMIT 1) AS title_ja,
                       count(*) OVER () AS total
                FROM open_findings f
                JOIN installations i ON i.id = f.installation_id
                JOIN assets a ON a.id = i.asset_id
                JOIN products p ON p.id = i.product_id
                JOIN vulnerabilities v ON v.cve_id = f.cve_id
                LEFT JOIN epss e ON e.cve_id = f.cve_id
                LEFT JOIN kev k ON k.cve_id = f.cve_id
                WHERE %(status)s IN ('all', f.status)
                  AND (%(triage)s IN ('all', f.triage) OR (%(triage)s = 'active' AND f.triage <> 'accepted'))
                  AND (%(priority)s = '' OR f.priority = %(priority)s)
                  AND (%(product)s = '' OR p.slug = %(product)s)
                  AND (%(asset)s = '' OR a.name = %(asset)s)
                  AND (%(cve)s = '' OR f.cve_id = upper(%(cve)s))
                  AND (NOT %(overdue)s OR f.due_date < current_date)
                ORDER BY {PRIORITY_ORDER}, v.cvss_score DESC NULLS FIRST, f.cve_id DESC, a.name
                LIMIT %(limit)s OFFSET %(offset)s""", params).fetchall()
    if not rows and page > 1:  # Return the correct count even past the last page
        return findings(status, priority, product, asset, cve, overdue, triage, 1, 1) | {"page": page, "size": size, "items": []}
    total = rows[0]["total"] if rows else 0
    return {"total": total, "page": page, "size": size, "items": rows}


@app.get("/api/plan", dependencies=auth)
def update_plan(product: str = "", asset: str = ""):
    with pool.connection() as conn:
        return plan.build(conn, product, asset)


@app.get("/api/products", dependencies=auth)
def products():
    with pool.connection() as conn:
        return conn.execute(
            """SELECT p.slug, p.name, p.nvd_synced_at, p.origin, p.cpes, p.created_at, p.requested_at IS NOT NULL AS fetching,
                 p.lookup_error, EXISTS (SELECT 1 FROM eol_products e WHERE e.name = p.eol_slug AND e.library) AS library,
                 (SELECT count(*) FROM installations i WHERE i.product_id = p.id) AS installations,
                 (SELECT count(*) FROM product_vulnerabilities pv WHERE pv.product_id = p.id) AS known_cves,
                 (SELECT count(DISTINCT f.cve_id) FROM open_findings f JOIN installations i ON i.id = f.installation_id
                  WHERE i.product_id = p.id AND f.triage <> 'accepted' AND f.status = 'affected') AS affected_cves,
                 rel.latest, rel.latest_date
               FROM products p
               LEFT JOIN LATERAL (SELECT latest, latest_date FROM releases r
                                  WHERE r.product_id = p.id ORDER BY position LIMIT 1) rel ON true
               ORDER BY installations DESC, p.name""").fetchall()


@app.delete("/api/products/{slug}", dependencies=auth)
def delete_product(slug: str, who: str = Depends(members.admin)):
    """Delete a product added by search. Catalog products and products registered on assets can't be deleted."""
    with pool.connection() as conn:
        lock_writes(conn)
        p = conn.execute("SELECT id, origin, cpes FROM products WHERE slug = %s", (slug,)).fetchone()
        if not p:
            raise HTTPException(404, msg("api.product_not_found"))
        if p["origin"] != "user":
            raise HTTPException(409, msg("api.catalog_product"))
        if conn.execute("SELECT 1 FROM installations WHERE product_id = %s LIMIT 1", (p["id"],)).fetchone():
            raise HTTPException(409, msg("api.product_in_use"))
        conn.execute("DELETE FROM products WHERE id = %s", (p["id"],))
        audit(conn, who, "product.delete", {"slug": slug, "cpes": p["cpes"]})
    return {"ok": True}


@app.get("/api/products/{slug}", dependencies=auth)
def product_detail(slug: str):
    with pool.connection() as conn:
        p = conn.execute("SELECT id, slug, name, cpes, nvd_synced_at FROM products WHERE slug = %s",
                         (slug,)).fetchone()
        if not p:
            raise HTTPException(404, msg("api.product_not_found"))
        p["releases"] = conn.execute(
            """SELECT cycle, release_date, latest, latest_date, is_eol, eol_date, link FROM releases
               WHERE product_id = %s ORDER BY position LIMIT 30""", (p["id"],)).fetchall()
        p["installations"] = conn.execute(
            f"""SELECT a.name AS asset, i.version, i.install_type, rel.cycle, rel.latest, rel.is_eol, rel.eol_date,
                  COALESCE(n.affected, 0) AS affected, COALESCE(n.unknown, 0) AS unknown
                FROM installations i JOIN assets a ON a.id = i.asset_id {COUNT_JOIN} {CYCLE_JOIN}
                WHERE i.product_id = %s ORDER BY a.name""", (p["id"],)).fetchall()
    return p




class LookupQuery(BaseModel):
    q: str = Field(min_length=1, max_length=100, pattern=NO_CONTROL)


class LookupChoice(BaseModel):
    cpes: list[str] = Field(min_length=1, max_length=5)


@app.post("/api/lookup", dependencies=auth)
def lookup_start(body: LookupQuery, who: str = Depends(members.editor)):
    try:
        with pool.connection() as conn:
            audit(conn, who, "lookup", {"q": body.q})
            return {"slug": lookup.start(conn, body.q)}
    except lookup.LookupRejected as e:
        raise HTTPException(422, str(e)) from e


@app.get("/api/lookup", dependencies=auth)
def lookup_result(q: str = Query(max_length=100, pattern=NO_CONTROL)):
    with pool.connection() as conn:
        return lookup.search_result(conn, q)


@app.get("/api/lookup/directory", dependencies=auth)
def lookup_directory(category: str = Query("", max_length=40, pattern=NO_CONTROL), q: str = Query("", max_length=100, pattern=NO_CONTROL)):
    with pool.connection() as conn:
        return lookup.directory(conn, category, q)


class DirectoryChoice(BaseModel):
    name: str = Field(min_length=1, max_length=100, pattern=r"^[a-z0-9][a-z0-9._+\-]*$")


@app.post("/api/lookup/directory", dependencies=auth)
def lookup_from_directory(body: DirectoryChoice, who: str = Depends(members.editor)):
    try:
        with pool.connection() as conn:
            out = lookup.from_eol(conn, body.name)
            audit(conn, who, "lookup.directory", {"name": body.name, **out})
            return out
    except lookup.LookupRejected as e:
        raise HTTPException(422, str(e)) from e


@app.post("/api/lookup/select", dependencies=auth)
def lookup_select(body: LookupChoice, who: str = Depends(members.editor)):
    try:
        with pool.connection() as conn:
            slug = lookup.select(conn, body.cpes)
            audit(conn, who, "lookup.select", {"slug": slug, "cpes": body.cpes})
            return {"slug": slug}
    except lookup.LookupRejected as e:
        raise HTTPException(422, str(e)) from e


@app.post("/api/lookup/{slug}/refresh", dependencies=auth, status_code=202)
def lookup_refresh(slug: str, _: str = Depends(members.editor)):
    with pool.connection() as conn:
        if not lookup.refresh(conn, slug):
            raise HTTPException(404, msg("api.product_not_found"))
    return {"ok": True}


@app.get("/api/lookup/{slug}", dependencies=auth)
def lookup_detail(slug: str, version: str = Query("", max_length=64, pattern=NO_CONTROL)):
    with pool.connection() as conn:
        if not (out := lookup.detail(conn, slug, version)):
            raise HTTPException(404, msg("api.product_not_found"))
    return out


@app.get("/api/applications", dependencies=auth)
def applications():
    with pool.connection() as conn:
        return apps.list_apps(conn)


@app.get("/api/applications/{app_id}", dependencies=auth)
def application_detail(app_id: int):
    with pool.connection() as conn:
        if not (out := apps.detail(conn, app_id)):
            raise HTTPException(404, msg("api.app_not_found"))
    return out


@app.post("/api/applications", dependencies=auth)
def upload_application(file: UploadFile = File(), name: str = Form(min_length=1, max_length=200, pattern=NO_CONTROL),
                       environment: str = Form("", max_length=100, pattern=NO_CONTROL),
                       owner: str = Form("", max_length=200, pattern=NO_CONTROL),
                       internet_facing: Literal["", "true", "false"] = Form(""), asset: str = Form("", max_length=200),
                       who: str = Depends(members.editor)):
    """Replace components. If any is invalid, register nothing. The worker queries OSV."""
    content = file.file.read(MAX_SBOM_BYTES + 1)
    if len(content) > MAX_SBOM_BYTES:
        raise HTTPException(413, msg("api.file_too_large"))
    fmt, components, skipped, errors = sbom.parse(content, file.filename or "")
    if errors:
        raise HTTPException(422, errors[:20])
    body = {"name": name.strip(), "environment": environment.strip(), "owner": owner.strip(), "asset": asset.strip(),
            "internet_facing": {"true": True, "false": False}.get(internet_facing)}
    with pool.connection() as conn:
        try:
            app_id = apps.save(conn, body, fmt, components)
        except apps.UnknownAsset as e:
            raise HTTPException(422, str(e)) from None
        summary = {"name": body["name"], "format": fmt, "components": len(components), "skipped": skipped,
                   "unsupported": sum(not c["ecosystem"] for c in components)}
        audit(conn, who, "application.upload", summary)
    return summary | {"id": app_id}


@app.delete("/api/applications/{app_id}", dependencies=auth)
def delete_application(app_id: int, who: str = Depends(members.editor)):
    with pool.connection() as conn:
        apps.lock(conn)
        row = conn.execute("DELETE FROM applications WHERE id = %s RETURNING name", (app_id,)).fetchone()
        if not row:
            raise HTTPException(404, msg("api.app_not_found"))
        audit(conn, who, "application.delete", row)
    return {"ok": True}


@app.get("/api/app-findings", dependencies=auth)
def app_findings(application: str = "", status: Literal["affected", "unknown", "all"] = "affected",
                 priority: Literal["", "critical", "high", "medium", "low"] = "", page: int = 1, size: int = 50):
    size, page = min(max(size, 1), MAX_ITEMS), max(page, 1)
    with pool.connection() as conn:
        rows = apps.findings(conn, application, status, priority, size, (page - 1) * size)
    return {"total": rows[0]["total"] if rows else 0, "page": page, "size": size, "items": rows}


@app.get("/api/vulnerabilities/{cve_id}", dependencies=auth)
def vulnerability(cve_id: str):
    with pool.connection() as conn:
        v = conn.execute(
            """SELECT v.cve_id, v.published, v.modified, v.nvd_status, v.description, v.cvss_score::float,
                      v.cvss_version, v.cvss_vector, v.refs, e.score AS epss, e.percentile AS epss_percentile,
                      k.date_added AS kev_added, k.required_action AS kev_action, k.ransomware
               FROM vulnerabilities v LEFT JOIN epss e USING (cve_id) LEFT JOIN kev k USING (cve_id)
               WHERE v.cve_id = upper(%s)""", (cve_id,)).fetchone()
        if not v:
            raise HTTPException(404, msg("api.vuln_not_found"))
        v["advisories"] = conn.execute(
            """SELECT source, title, description, link FROM advisories WHERE cve_ids @> ARRAY[%s]
               ORDER BY cardinality(cve_ids) LIMIT 5""", (v["cve_id"],)).fetchall()
    v["findings"] = findings(status="affected", cve=v["cve_id"], triage="all", size=MAX_ITEMS)["items"]
    v["unknown"] = findings(status="unknown", cve=v["cve_id"], triage="all", size=MAX_ITEMS)["items"]
    return v


@app.get("/api/assets", dependencies=auth)
def assets():
    with pool.connection() as conn:
        rows = conn.execute("SELECT id, name, environment, owner, internet_facing, os, reported_at FROM assets ORDER BY name").fetchall()
        items = conn.execute(
            f"""SELECT i.id, i.asset_id, p.name AS product, p.slug, i.version, i.install_type, i.collected,
                  rel.latest, rel.is_eol, p.nvd_synced_at IS NOT NULL AS synced, p.known_latest, p.version_scheme,
                  COALESCE(n.affected, 0) AS affected, COALESCE(n.unknown, 0) AS unknown
                FROM installations i JOIN products p ON p.id = i.product_id {COUNT_JOIN} {CYCLE_JOIN} ORDER BY p.name""").fetchall()
    by_asset: dict = {}
    for item in items:
        known, scheme = item.pop("known_latest"), item.pop("version_scheme")
        # Major version above the latest known: may be a nonexistent version (e.g. mixed up with another product's)
        item["version_warning"] = known if beyond_known({"version_scheme": scheme}, item["version"], item["install_type"], known) else None
        by_asset.setdefault(item["asset_id"], []).append(item)
    return [a | {"installations": by_asset.get(a["id"], [])} for a in rows]


class Registration(BaseModel):
    asset: str = Field(min_length=1, max_length=200)
    environment: str = Field("", max_length=100)
    owner: str = Field("", max_length=200)
    internet_facing: bool | None = None
    product: str = Field(min_length=1, max_length=100)
    version: str = Field(min_length=1, max_length=64)
    install_type: Literal["upstream", "distro"] = "upstream"
    os: Literal["", *OS_KEYS] = ""


@app.post("/api/installations", dependencies=auth, status_code=201)
def add_installation(body: Registration, who: str = Depends(members.editor)):
    with pool.connection() as conn:
        lock_writes(conn)
        try:
            register(conn, body.model_dump())
        except UnknownProduct:
            raise HTTPException(422, msg("api.unknown_product", body.product)) from None
        recompute_assets(conn, [body.asset])
        audit(conn, who, "installation.upsert", body.model_dump())
    return {"ok": True}


@app.post("/api/import", dependencies=auth)
def import_csv(file: UploadFile = File(), who: str = Depends(members.editor)):
    """Register only if all rows are valid. Assets absent from the CSV are not deleted."""
    content = file.file.read(MAX_CSV_BYTES + 1)
    if len(content) > MAX_CSV_BYTES:
        raise HTTPException(413, msg("api.csv_too_large"))
    rows, errors = parse_csv(content)
    with pool.connection() as conn:
        known = {r["slug"] for r in conn.execute("SELECT slug FROM products")}
        errors += [msg("api.unknown_product", s) for s in sorted({r["product"] for r in rows if r["product"]} - known)]
        if errors or not rows:
            raise HTTPException(422, errors[:20] or [msg("csv.no_rows")])
        lock_writes(conn)
        for row in rows:
            register(conn, row)
        recompute_assets(conn, sorted({r["asset"] for r in rows}))
        audit(conn, who, "csv.import", {"rows": len(rows)})
    return {"imported": len(rows)}


@app.post("/api/ingest", dependencies=token_only)  # Authenticated with the per-asset token, not a member
def ingest_report(asset: str, content: bytes = Body(media_type="text/csv"), x_ingest_token: str = Header("")):
    if not authorized(asset, x_ingest_token):
        raise HTTPException(403, msg("ingest.token"))
    if len(content) > MAX_CSV_BYTES:
        raise HTTPException(413, msg("api.csv_too_large"))
    with pool.connection() as conn:
        try:
            result = ingest(conn, asset, content)
        except IngestError as e:
            raise HTTPException(422, e.args[0]) from None
        except UnknownProduct as e:
            raise HTTPException(422, msg("api.unknown_product", e)) from None
        if result["changed"]:
            audit(conn, f"collector:{asset}", "ingest", result)
    return result


class Decision(BaseModel):
    finding_ids: list[int] = Field(min_length=1, max_length=2 * MAX_ITEMS)
    state: Literal["open", "in_progress", "accepted"]
    reason: str = Field("", max_length=1000)
    until: date | None = None


@app.post("/api/decisions", dependencies=auth)
def decide(body: Decision, who: str = Depends(members.editor)):
    reason = body.reason.strip()
    if body.state == "accepted":
        if not reason:
            raise HTTPException(422, msg("api.reason_required"))
        if not body.until or not date.today() <= body.until <= date.today() + timedelta(days=366):
            raise HTTPException(422, msg("api.until_range"))
    until = body.until if body.state == "accepted" else None
    with pool.connection() as conn:
        lock_writes(conn)
        if body.state == "open":
            rows = conn.execute("DELETE FROM decisions WHERE finding_id = ANY(%s) RETURNING finding_id", (body.finding_ids,)).fetchall()
        else:
            rows = conn.execute(
                """INSERT INTO decisions (finding_id, state, reason, until, status, priority, had_fix, decided_by)
                   SELECT id, %s, %s, %s, status, priority, fixed_version IS NOT NULL, %s FROM findings
                   WHERE id = ANY(%s) AND resolved_at IS NULL
                   ON CONFLICT (finding_id) DO UPDATE SET state = EXCLUDED.state, reason = EXCLUDED.reason, until = EXCLUDED.until,
                     status = EXCLUDED.status, priority = EXCLUDED.priority, had_fix = EXCLUDED.had_fix,
                     decided_by = EXCLUDED.decided_by, decided_at = now()
                   RETURNING finding_id""", (body.state, reason, until, who, body.finding_ids)).fetchall()
        if body.state == "accepted":  # Notify again when it returns to the list
            conn.execute("UPDATE findings SET notified_priority = NULL WHERE id = ANY(%s)", ([r["finding_id"] for r in rows],))
        audit(conn, who, "finding.decide", body.model_dump(mode="json"))
    return {"updated": len(rows)}


class Edit(BaseModel):
    """In edits, blank means "clear" (unlike registration, where blank means "unchanged"). Asset attributes apply to all its products."""
    asset: str = Field(min_length=1, max_length=200)
    environment: str = Field("", max_length=100)
    owner: str = Field("", max_length=200)
    internet_facing: bool = False
    os: Literal["", *OS_KEYS] = ""
    version: str = Field(min_length=1, max_length=64)
    install_type: Literal["upstream", "distro"] = "upstream"


@app.put("/api/installations/{installation_id}", dependencies=auth)
def edit_installation(installation_id: int, body: Edit, who: str = Depends(members.editor)):
    with pool.connection() as conn:
        lock_writes(conn)
        row = conn.execute("""SELECT i.asset_id, a.name FROM installations i JOIN assets a ON a.id = i.asset_id
                              WHERE i.id = %s""", (installation_id,)).fetchone()
        if not row:
            raise HTTPException(404, msg("api.not_found"))
        name = body.asset.strip()
        if conn.execute("SELECT 1 FROM assets WHERE name = %s AND id <> %s", (name, row["asset_id"])).fetchone():
            raise HTTPException(409, msg("api.asset_taken", name))
        conn.execute("""UPDATE assets SET name = %s, environment = %s, owner = %s, internet_facing = %s, os = %s WHERE id = %s""",
                     (name, body.environment.strip(), body.owner.strip(), body.internet_facing, body.os, row["asset_id"]))
        # A hand-fixed version is no longer from auto-collection (the next auto-collection may still overwrite it)
        conn.execute("""UPDATE installations SET version = %s, install_type = %s, collected = false, updated_at = now()
                        WHERE id = %s""", (body.version.strip(), body.install_type, installation_id))
        recompute_assets(conn, [name])
        audit(conn, who, "installation.edit", {"id": installation_id, "before": row["name"], **body.model_dump()})
    return {"ok": True}


@app.delete("/api/installations/{installation_id}", dependencies=auth)
def delete_installation(installation_id: int, who: str = Depends(members.editor)):
    with pool.connection() as conn:
        lock_writes(conn)
        row = conn.execute("DELETE FROM installations WHERE id = %s RETURNING asset_id, product_id, version",
                           (installation_id,)).fetchone()
        if not row:
            raise HTTPException(404, msg("api.not_found"))
        conn.execute("""DELETE FROM assets a WHERE id = %s
                        AND NOT EXISTS (SELECT 1 FROM installations WHERE asset_id = a.id)""", (row["asset_id"],))
        audit(conn, who, "installation.delete", row)
    return {"ok": True}


@app.post("/api/sync", dependencies=auth, status_code=202)
def request_sync(who: str = Depends(members.editor)):
    with pool.connection() as conn:
        conn.execute("""INSERT INTO sync_requests (requested_at)
                        SELECT now() WHERE NOT EXISTS (SELECT 1 FROM sync_requests WHERE handled_at IS NULL)""")
        audit(conn, who, "sync.request", {})
        return sync_progress(conn)
