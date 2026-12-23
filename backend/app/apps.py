"""App dependencies and their findings (app_findings). No external access (OSV queries are done by the worker)."""

from .config import settings
from .i18n import msg
from .matching import AFFECTED, prioritize
from .packages import SEVERITY_FLOOR, judge, recommend
from .sbom import with_version

APP_LOCK = 72005
LIMITS = {"name": 200, "environment": 100, "owner": 200}  # characters


def lock(conn) -> None:
    """Serialize findings writes (scheduled fetches and matching right after UI import can overlap)."""
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (APP_LOCK,))


class UnknownAsset(Exception):
    pass


def save(conn, app: dict, fmt: str, components: list[dict]) -> int:
    """Replace an app's components. Blank attributes keep registered values; "-" clears. Same-version parts keep their findings."""
    asset_id = None
    if app.get("asset"):
        row = conn.execute("SELECT id FROM assets WHERE name = %s", (app["asset"],)).fetchone()
        if not row:
            raise UnknownAsset(msg("apps.unknown_asset", app["asset"]))
        asset_id = row["id"]
    lock(conn)
    app_id = conn.execute(
        """INSERT INTO applications (name, environment, owner, internet_facing, asset_id, source_format, uploaded_at)
           VALUES (%(name)s, %(environment)s, %(owner)s, COALESCE(%(internet_facing)s::boolean, false), %(asset_id)s, %(fmt)s, now())
           ON CONFLICT (name) DO UPDATE SET
             environment = CASE EXCLUDED.environment WHEN '' THEN applications.environment WHEN '-' THEN '' ELSE EXCLUDED.environment END,
             owner = CASE EXCLUDED.owner WHEN '' THEN applications.owner WHEN '-' THEN '' ELSE EXCLUDED.owner END,
             internet_facing = COALESCE(%(internet_facing)s::boolean, applications.internet_facing),
             asset_id = COALESCE(EXCLUDED.asset_id, applications.asset_id),
             source_format = EXCLUDED.source_format, uploaded_at = now()
           RETURNING id""",
        {"environment": "", "owner": "", "internet_facing": None} | app | {"asset_id": asset_id, "fmt": fmt}).fetchone()["id"]
    conn.execute("UPDATE applications SET environment = '' WHERE id = %s AND environment = '-'", (app_id,))
    conn.execute("UPDATE applications SET owner = '' WHERE id = %s AND owner = '-'", (app_id,))
    conn.execute("DELETE FROM app_components WHERE application_id = %s AND NOT purl = ANY(%s)",
                 (app_id, [c["purl"] for c in components]))
    with conn.cursor() as cur:
        cur.executemany(
            """INSERT INTO app_components (application_id, purl, package, ecosystem, name, version, direct)
               VALUES (%(app)s, %(purl)s, %(package)s, %(ecosystem)s, %(name)s, %(version)s, %(direct)s)
               ON CONFLICT (application_id, purl) DO UPDATE SET direct = EXCLUDED.direct""",
            [c | {"app": app_id} for c in components])
    recompute(conn, [app_id])
    return app_id


def recompute(conn, app_ids: list[int] | None = None) -> set[tuple[str, str, str]]:
    """Rebuild findings and recommended versions from OSV results (DB). Return (purl, package, version) of unchecked ones."""
    lock(conn)
    comps = conn.execute(
        """SELECT c.*, a.internet_facing, q.vuln_ids FROM app_components c JOIN applications a ON a.id = c.application_id
           LEFT JOIN osv_queries q ON q.purl = c.purl
           WHERE (%s::bigint[] IS NULL OR c.application_id = ANY(%s)) ORDER BY c.id""", (app_ids, app_ids)).fetchall()
    queries = conn.execute("SELECT package, version, vuln_ids FROM osv_queries WHERE package = ANY(%s)",
                           (list({c["package"] for c in comps}),)).fetchall()
    records = {r["id"]: r for r in conn.execute(
        """SELECT v.id, v.aliases, v.affected, v.withdrawn IS NOT NULL AS withdrawn, v.severity,
             COALESCE(v.cvss_score, (SELECT max(n.cvss_score) FROM vulnerabilities n WHERE n.cve_id = ANY(v.cve_ids)))::float AS cvss,
             (SELECT max(e.percentile) FROM epss e WHERE e.cve_id = ANY(v.cve_ids)) AS percentile,
             EXISTS (SELECT 1 FROM kev k WHERE k.cve_id = ANY(v.cve_ids)) AS in_kev
           FROM osv_vulns v WHERE v.id IN (SELECT unnest(vuln_ids) FROM osv_queries WHERE package = ANY(%s))""",
        (list({c["package"] for c in comps}),))}
    by_package: dict[str, dict[str, set]] = {}
    for q in queries:
        by_package.setdefault(q["package"], {})[q["version"]] = {i for i in q["vuln_ids"] if i in records and not records[i]["withdrawn"]}
    unchecked = set()
    for c in comps:
        rows = []
        # Don't count withdrawn records. Merge aliases of one vuln (GHSA and PYSEC, etc.) into one
        for group in same_vulns([records[i] for i in c["vuln_ids"] or [] if i in records and not records[i]["withdrawn"]]):
            rep = min(group, key=lambda r: (r["cvss"] is None, not r["id"].startswith("GHSA-"), r["id"]))
            results = [judge(r, c["ecosystem"], c["name"], c["version"]) for r in [rep, *(r for r in group if r is not rep)]]
            res = next((x for x in results if x.status == AFFECTED), results[0])
            scores = [r["cvss"] if r["cvss"] is not None else SEVERITY_FLOOR.get((r["severity"] or "").upper()) for r in group]
            priority = prioritize(res.status, max((x for x in scores if x is not None), default=None),
                                  max((r["percentile"] for r in group if r["percentile"] is not None), default=None),
                                  any(r["in_kev"] for r in group), c["internet_facing"])
            rows.append({"comp": c["id"], "vuln": rep["id"], "status": res.status, "priority": priority, "reason": res.reason,
                         "fixed": res.fixed_version, "sla": settings.sla_days[priority]})
        with conn.cursor() as cur:
            cur.executemany(_UPSERT, rows)
            cur.execute("""UPDATE app_findings SET resolved_at = now()
                           WHERE component_id = %s AND resolved_at IS NULL AND NOT vuln_id = ANY(%s)""",
                        (c["id"], [r["vuln"] for r in rows]))
        upgrade, note = None, ""
        if any(r["status"] == AFFECTED for r in rows):
            hits = by_package.get(c["package"], {})
            known = [records[i] for i in set().union(*hits.values())]
            upgrade, note = recommend(c["ecosystem"], c["name"], c["version"], known, hits)
            if upgrade and upgrade not in hits:
                unchecked.add((with_version(c["package"], upgrade), c["package"], upgrade))
        conn.execute("UPDATE app_components SET upgrade = %s, upgrade_note = %s WHERE id = %s", (upgrade, note, c["id"]))
    return unchecked


def same_vulns(recs: list[dict]) -> list[list[dict]]:
    """Group records sharing an id or alias."""
    groups: list[tuple[set, list]] = []
    for r in recs:
        names, members = {r["id"], *r["aliases"]}, [r]
        for g in [g for g in groups if g[0] & names]:
            groups.remove(g)
            names |= g[0]
            members += g[1]
        groups.append((names, members))
    return [g[1] for g in groups]


# Due dates count from the day it reached that priority; reset on recurrence (same rule as service._UPSERT)
_UPSERT = """
INSERT INTO app_findings AS f (component_id, vuln_id, status, priority, reason, fixed_version, due_date)
VALUES (%(comp)s, %(vuln)s, %(status)s, %(priority)s, %(reason)s, %(fixed)s, current_date + %(sla)s::int)
ON CONFLICT (component_id, vuln_id) DO UPDATE SET
  status = EXCLUDED.status, priority = EXCLUDED.priority, reason = EXCLUDED.reason, fixed_version = EXCLUDED.fixed_version,
  first_seen = CASE WHEN f.resolved_at IS NULL THEN f.first_seen ELSE now() END,
  priority_since = CASE WHEN f.resolved_at IS NULL AND f.priority = EXCLUDED.priority THEN f.priority_since ELSE now() END,
  due_date = CASE WHEN f.resolved_at IS NULL AND f.priority = EXCLUDED.priority
                  THEN f.priority_since::date + %(sla)s::int ELSE EXCLUDED.due_date END,
  resolved_at = NULL
WHERE f.resolved_at IS NOT NULL
   OR (f.status, f.priority, f.reason, f.fixed_version)
      IS DISTINCT FROM (EXCLUDED.status, EXCLUDED.priority, EXCLUDED.reason, EXCLUDED.fixed_version)
   OR f.due_date IS DISTINCT FROM f.priority_since::date + %(sla)s::int
"""

PRIORITY_ORDER = "array_position(ARRAY['critical','high','medium','low'], f.priority)"


def list_apps(conn) -> list[dict]:
    return conn.execute(
        """SELECT a.id, a.name, a.environment, a.owner, a.internet_facing, a.source_format, a.uploaded_at, s.name AS asset,
             count(c.id) AS components,
             count(c.id) FILTER (WHERE c.ecosystem = '') AS unsupported,
             count(c.id) FILTER (WHERE c.ecosystem <> '' AND q.purl IS NULL) AS pending,
             min(q.queried_at) AS checked_at,
             COALESCE(sum(n.critical), 0) AS critical, COALESCE(sum(n.high), 0) AS high,
             COALESCE(sum(n.medium), 0) AS medium, COALESCE(sum(n.low), 0) AS low, COALESCE(sum(n.unknown), 0) AS unknown,
             COALESCE(sum(n.overdue), 0) AS overdue
           FROM applications a LEFT JOIN assets s ON s.id = a.asset_id
           LEFT JOIN app_components c ON c.application_id = a.id
           LEFT JOIN osv_queries q ON q.purl = c.purl
           LEFT JOIN (SELECT component_id,
                        count(*) FILTER (WHERE status = 'affected' AND priority = 'critical') AS critical,
                        count(*) FILTER (WHERE status = 'affected' AND priority = 'high') AS high,
                        count(*) FILTER (WHERE status = 'affected' AND priority = 'medium') AS medium,
                        count(*) FILTER (WHERE status = 'affected' AND priority = 'low') AS low,
                        count(*) FILTER (WHERE status = 'unknown') AS unknown,
                        count(*) FILTER (WHERE status = 'affected' AND due_date < current_date) AS overdue
                      FROM app_findings WHERE resolved_at IS NULL GROUP BY component_id) n ON n.component_id = c.id
           GROUP BY a.id, s.name ORDER BY a.name""").fetchall()


def findings(conn, application: str = "", status: str = "affected", priority: str = "", limit: int = 5000, offset: int = 0) -> list[dict]:
    """status is affected / unknown / all."""
    return conn.execute(
        f"""SELECT f.id, a.name AS application, a.internet_facing, f.vuln_id, v.cve_ids, v.summary, v.severity,
              COALESCE(v.cvss_score, (SELECT max(n.cvss_score) FROM vulnerabilities n WHERE n.cve_id = ANY(v.cve_ids)))::float
                AS cvss_score,
              (SELECT max(e.score) FROM epss e WHERE e.cve_id = ANY(v.cve_ids)) AS epss,
              EXISTS (SELECT 1 FROM kev k WHERE k.cve_id = ANY(v.cve_ids)) AS in_kev,
              (SELECT ad.title FROM advisories ad WHERE ad.cve_ids && v.cve_ids ORDER BY cardinality(ad.cve_ids) LIMIT 1) AS title_ja,
              EXISTS (SELECT 1 FROM vulnerabilities n WHERE n.cve_id = v.cve_ids[1]) AS cve_known,
              c.ecosystem, c.name AS package, c.version, c.direct, c.upgrade, f.status, f.priority, f.reason, f.fixed_version,
              f.due_date, f.due_date < current_date AS overdue, f.first_seen, count(*) OVER () AS total
            FROM app_findings f JOIN app_components c ON c.id = f.component_id JOIN applications a ON a.id = c.application_id
            JOIN osv_vulns v ON v.id = f.vuln_id
            WHERE f.resolved_at IS NULL AND (%(app)s = '' OR a.name = %(app)s) AND %(status)s IN ('all', f.status)
              AND (%(priority)s = '' OR f.priority = %(priority)s)
            ORDER BY {PRIORITY_ORDER}, f.status, cvss_score DESC NULLS FIRST, c.name, f.vuln_id
            LIMIT %(limit)s OFFSET %(offset)s""",
        {"app": application, "status": status, "priority": priority, "limit": limit, "offset": offset}).fetchall()


def detail(conn, app_id: int) -> dict | None:
    app = next((a for a in list_apps(conn) if a["id"] == app_id), None)
    if not app:
        return None
    upgrades = conn.execute(
        """SELECT c.ecosystem, c.name, c.version, c.direct, c.upgrade, c.upgrade_note, count(*) AS findings,
             (array_agg(f.priority ORDER BY array_position(ARRAY['critical','high','medium','low'], f.priority)))[1] AS priority
           FROM app_components c JOIN app_findings f ON f.component_id = c.id AND f.resolved_at IS NULL AND f.status = 'affected'
           WHERE c.application_id = %s GROUP BY c.id
           ORDER BY min(array_position(ARRAY['critical','high','medium','low'], f.priority)), c.name""", (app_id,)).fetchall()
    unchecked = conn.execute(
        """SELECT c.purl, c.ecosystem = '' AS unsupported FROM app_components c LEFT JOIN osv_queries q ON q.purl = c.purl
           WHERE c.application_id = %s AND (c.ecosystem = '' OR q.purl IS NULL) ORDER BY c.purl LIMIT 200""", (app_id,)).fetchall()
    withdrawn = conn.execute(
        """SELECT DISTINCT v.id FROM app_components c JOIN osv_queries q ON q.purl = c.purl JOIN osv_vulns v ON v.id = ANY(q.vuln_ids)
           WHERE c.application_id = %s AND v.withdrawn IS NOT NULL ORDER BY v.id""", (app_id,)).fetchall()
    return app | {"findings": findings(conn, app["name"], "all"), "upgrades": upgrades, "unchecked": unchecked,
                  "withdrawn": [r["id"] for r in withdrawn]}
