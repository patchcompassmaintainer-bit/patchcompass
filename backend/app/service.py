"""Recomputing findings, and registering assets."""

import csv
import io
import logging
import re

from . import apps, distro
from .config import settings
from .db import WRITE_LOCK
from .i18n import join, msg
from .matching import NON_LINUX, NOT_AFFECTED, UNKNOWN, Verdict, evaluate, prioritize, unassessed
from .versions import compare, cycle_of, parse, target

log = logging.getLogger(__name__)
INSTALL_TYPES = {"upstream", "distro"}
MAX_ROWS = 10_000
LIMITS = {"asset": 200, "environment": 100, "owner": 200, "product": 100, "version": 64}  # characters
CSV_COLUMNS = ["asset", "environment", "owner", "internet_facing", "product", "version", "install_type", "os"]


def lock_writes(conn) -> None:
    """Serialize asset and finding writes. Prevents deadlocks from mismatched row-lock order and overwrites with stale asset data."""
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (WRITE_LOCK,))


def recompute_all(conn) -> None:
    """Commit per product so UI registration isn't kept waiting. One product's failure doesn't stop others; report at the end."""
    failed = []
    for r in conn.execute("SELECT DISTINCT product_id FROM installations ORDER BY 1").fetchall():
        conn.commit()
        try:
            lock_writes(conn)
            recompute(conn, r["product_id"])
        except Exception:
            conn.rollback()
            log.exception("recompute failed: product %s", r["product_id"])
            failed.append(str(r["product_id"]))
    conn.commit()
    try:  # Reflect KEV and EPSS changes in the priority of app libraries too
        apps.recompute(conn)
        conn.commit()
    except Exception:
        conn.rollback()
        log.exception("recompute failed: applications")
        failed.append(msg("applications"))
    if failed:
        raise RuntimeError(msg("src.recompute_failed", join(failed)))


def recompute(conn, product_id: int, installation_ids: list[int] | None = None) -> None:
    """Acquire lock_writes() before calling."""
    product = conn.execute("SELECT * FROM products WHERE id = %s", (product_id,)).fetchone()
    installations = conn.execute(
        """SELECT i.id, i.version, i.install_type, a.internet_facing, a.os
           FROM installations i JOIN assets a ON a.id = i.asset_id
           WHERE i.product_id = %s AND (%s::bigint[] IS NULL OR i.id = ANY(%s))
           ORDER BY i.id""",
        (product_id, installation_ids, installation_ids)).fetchall()
    if not installations:
        return
    vulns = load_vulns(conn, product_id)
    os_data = load_distro(conn, product, installations)
    conn.execute("UPDATE products SET known_latest = %s WHERE id = %s AND known_latest IS DISTINCT FROM %s",
                 (latest := os_data.latest(vulns), product_id, latest))
    cache: dict = {}
    for inst in installations:
        key = (inst["version"], inst["install_type"], inst["os"], inst["internet_facing"])
        if key not in cache:
            cache[key] = judge(product, vulns, os_data, inst)
        rows = [r | {"inst": inst["id"], "sla": settings.sla_days[r["priority"]]} for r in cache[key]]
        with conn.cursor() as cur:
            cur.executemany(_UPSERT, rows)
            cur.execute("""UPDATE findings SET resolved_at = now()
                           WHERE installation_id = %s AND resolved_at IS NULL AND NOT cve_id = ANY(%s)""",
                        (inst["id"], [r["cve"] for r in rows]))


def load_vulns(conn, product_id: int) -> list[dict]:
    return conn.execute(
        """SELECT v.cve_id, v.cvss_score::float, v.configurations, v.affected, e.percentile, k.cve_id IS NOT NULL AS in_kev,
                  pv.via, v.published, v.published > now() - interval '14 days' AS recent
           FROM product_vulnerabilities pv JOIN vulnerabilities v USING (cve_id)
           LEFT JOIN epss e USING (cve_id) LEFT JOIN kev k USING (cve_id)
           WHERE pv.product_id = %s""", (product_id,)).fetchall()


def upstream_verdict(product: dict, vuln: dict, inst: dict, releases: list[dict]) -> Verdict:
    """Verdict from upstream data. If the vendor hasn't assessed an end-of-life cycle, don't mark it "not affected"."""
    args = product["cpes"], product["cna_products"], vuln["configurations"], vuln["affected"]
    scheme = product.get("version_scheme") or ""
    verdict = evaluate(inst["version"], inst["install_type"], *args, scheme)
    if verdict.reason == NON_LINUX and product.get("origin") == "user":  # Products added via search may be used on Windows
        return Verdict(UNKNOWN, msg("m.windows_only"), verdict.source)
    if verdict.status == NOT_AFFECTED:
        version = target(inst["version"], inst["install_type"], scheme)
        if _ended(version, vuln["published"].date(), releases) and unassessed(version, *args, releases, scheme):
            return Verdict(UNKNOWN, distro.UNASSESSED, verdict.source)
    return verdict


def _ended(version: str, on, releases: list[dict]) -> bool:
    """Whether the release cycle in use had reached end of life on that date."""
    own = cycle_of(version, releases)
    if not own:
        # Cycles too old to be listed are assumed to have ended before the oldest listed cycle
        known = [r for r in releases if parse(r["cycle"])]
        own = min(known, key=lambda r: parse(r["cycle"]), default=None)
        if not own or compare(version, own["cycle"]) != -1:
            return False
    return on > own["eol_date"] if own["eol_date"] else bool(own.get("is_eol"))


def known_latest(product: dict, vulns: list[dict], releases: list[dict]) -> str | None:
    """Newest known version of this product, from endoflife.date's latest and the versions in NVD's affected ranges for it."""
    scheme, names = product.get("version_scheme") or "", set(product["cpes"])
    seen = [r["latest"] for r in releases if r.get("latest")]
    for v in vulns:
        for conf in v["configurations"] or []:
            for node in conf.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    parts = str(m.get("criteria", "")).split(":")
                    if len(parts) < 6 or f"{parts[3]}:{parts[4]}" not in names:
                        continue
                    seen += [parts[5]] if parts[5] not in ("*", "-", "") else []
                    seen += [m[k] for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding",
                                            "versionEndExcluding") if m.get(k)]
    best = None
    for s in seen:
        t = target(str(s), "upstream", scheme)
        if parse(t) is not None and (best is None or compare(t, best) == 1):
            best = t
    return best


def beyond_known(product: dict, version: str, install_type: str, latest: str | None) -> bool:
    """Major version is greater than the newest known one. Catches mix-ups like registering React 19.0.0 as a Next.js version."""
    if install_type != "upstream" or not latest:
        return False
    a = re.search(r"\d+", target(version, "upstream", product.get("version_scheme") or ""))
    b = re.search(r"\d+", latest)
    return bool(a and b) and int(a[0]) > int(b[0])


def judge(product: dict, vulns: list[dict], os_data: "DistroData", inst: dict) -> list[dict]:
    """For one installation (version, install_type, os), return the affected and undetermined CVEs."""
    use_os = inst["install_type"] == "distro" and bool(inst["os"])
    latest = os_data.latest(vulns)
    beyond = beyond_known(product, inst["version"], inst["install_type"], latest)
    rows = []
    for v in vulns:
        if v["via"] == "distro" and not use_os:
            continue  # CVEs found only from OS data don't apply to the upstream build
        verdict, minor = upstream_verdict(product, v, inst, os_data.releases), False
        if use_os:
            os_verdict, minor = os_data.evaluate(inst["version"], inst["os"], v["cve_id"], v["recent"])
            verdict = os_verdict if v["via"] == "distro" else distro.combine(verdict, os_verdict, inst["version"], os_data.releases)
        if verdict.status == NOT_AFFECTED:
            if not beyond:
                continue
            # A version that may not exist is never reported as "not affected"
            verdict = Verdict(UNKNOWN, msg("m.beyond_known", inst["version"], latest), verdict.source)
        priority = prioritize(verdict.status, v["cvss_score"], v["percentile"], v["in_kev"], inst["internet_facing"], minor)
        rows.append({"cve": v["cve_id"], "status": verdict.status, "priority": priority, "reason": verdict.reason,
                     "source": verdict.source, "fixed": verdict.fixed_version})
    return rows


class DistroData:
    """OS fix data and the product's release cycles"""

    def __init__(self, product: dict, rows: list[dict], releases: list[dict]):
        self.product, self.releases = product, releases
        self._latest: tuple | None = None
        self.known = distro.known_streams(((r["os"], r["package"], r["fixed_version"]) for r in rows), product["stream"])
        self.by_cve: dict[str, list[distro.Status]] = {}
        for r in rows:
            self.by_cve.setdefault(r.pop("cve_id"), []).append(distro.Status(**r))

    def latest(self, vulns: list[dict]) -> str | None:
        if self._latest is None or self._latest[0] is not vulns:
            self._latest = (vulns, known_latest(self.product, vulns, self.releases))
        return self._latest[1]

    def evaluate(self, version: str, os: str, cve: str, recent: bool = False):
        return distro.evaluate(version, os, package_names(self.product, version, os), self.product["stream"],
                               self.by_cve.get(cve, []), self.known, recent)


def package_names(product: dict, version: str, os: str) -> list[str]:
    deb = distro.family(os) in distro.DEB
    return distro.package_names(product["deb_packages" if deb else "rpm_packages"], version)


def load_distro(conn, product: dict, installations: list[dict]) -> DistroData:
    names = {n for i in installations if i["install_type"] == "distro" and i["os"]
             for n in package_names(product, i["version"], i["os"])}
    rows = conn.execute("""SELECT cve_id, os, package, status, fixed_version, stream, note, minor
                           FROM distro_status WHERE package = ANY(%s)""", (list(names),)).fetchall() if names else []
    releases = conn.execute("SELECT cycle, eol_date, is_eol, latest FROM releases WHERE product_id = %s",
                            (product.get("id") or product["product_id"],)).fetchall()
    return DistroData(product, rows, releases)


# Due dates count from the day it reached that priority; reset on recurrence
_UPSERT = """
INSERT INTO findings AS f (installation_id, cve_id, status, priority, reason, source, fixed_version, due_date)
VALUES (%(inst)s, %(cve)s, %(status)s, %(priority)s, %(reason)s, %(source)s, %(fixed)s,
        current_date + %(sla)s::int)
ON CONFLICT (installation_id, cve_id) DO UPDATE SET
  status = EXCLUDED.status, priority = EXCLUDED.priority, reason = EXCLUDED.reason,
  source = EXCLUDED.source, fixed_version = EXCLUDED.fixed_version,
  first_seen = CASE WHEN f.resolved_at IS NULL THEN f.first_seen ELSE now() END,
  priority_since = CASE WHEN f.resolved_at IS NULL AND f.priority = EXCLUDED.priority
                        THEN f.priority_since ELSE now() END,
  due_date = CASE WHEN f.resolved_at IS NULL AND f.priority = EXCLUDED.priority
                  THEN f.priority_since::date + %(sla)s::int ELSE EXCLUDED.due_date END,
  notified_priority = CASE WHEN f.resolved_at IS NULL THEN f.notified_priority END,
  resolved_at = NULL
WHERE f.resolved_at IS NOT NULL
   OR (f.status, f.priority, f.reason, f.source, f.fixed_version)
      IS DISTINCT FROM (EXCLUDED.status, EXCLUDED.priority, EXCLUDED.reason, EXCLUDED.source, EXCLUDED.fixed_version)
   OR f.due_date IS DISTINCT FROM f.priority_since::date + %(sla)s::int  -- the due-date settings changed
"""


def parse_csv(content: bytes) -> tuple[list[dict], list[str]]:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = content.decode("cp932")  # Japanese Excel's default
        except UnicodeDecodeError:
            return [], [msg("csv.encoding")]
    reader = csv.DictReader(io.StringIO(text))
    missing = {"asset", "product", "version"} - set(reader.fieldnames or [])
    if missing:
        return [], [msg("csv.missing", ", ".join(sorted(missing)))]
    rows, errors = [], []
    for raw in reader:
        row = {c: (raw.get(c) or "").strip() for c in CSV_COLUMNS}
        line = reader.line_num
        if not any(row.values()):
            continue
        facing = row["internet_facing"].lower()
        if facing not in ("", "true", "false", "1", "0", "yes", "no"):
            errors.append(msg("csv.facing", line))
        row["internet_facing"] = facing in ("true", "1", "yes") if facing else None
        row["install_type"] = row["install_type"] or "upstream"
        if row["install_type"] not in INSTALL_TYPES:
            errors.append(msg("csv.install_type", line))
        row["os"] = row["os"].lower()
        if row["os"] and row["os"] not in distro.OS_KEYS:
            errors.append(msg("csv.os", line, row["os"], ", ".join(distro.OS_KEYS)))
        for col in ("asset", "product", "version"):
            if not row[col]:
                errors.append(msg("csv.empty", line, col))
        for col, limit in LIMITS.items():
            if len(row[col]) > limit:
                errors.append(msg("csv.long", line, col, limit))
        rows.append(row)
    if len(rows) > MAX_ROWS:
        errors.insert(0, msg("csv.too_many", MAX_ROWS))
    return rows, errors


class UnknownProduct(Exception):
    pass


def register(conn, row: dict, collected: bool = False) -> None:
    """Blank asset attributes keep the registered value. Environment and owner can be cleared with "-"."""
    product = conn.execute("SELECT id FROM products WHERE slug = %s", (row["product"],)).fetchone()
    if not product:
        raise UnknownProduct(row["product"])
    # Vuln data isn't updated while nothing is installed. Refetch rather than show stale "not affected"
    conn.execute("""UPDATE products SET nvd_synced_at = NULL WHERE id = %s AND nvd_synced_at < now() - interval '1 day'
                    AND NOT EXISTS (SELECT 1 FROM installations WHERE product_id = products.id)""", (product["id"],))
    asset = conn.execute(
        """INSERT INTO assets (name, environment, owner, internet_facing, os)
           VALUES (%(asset)s, %(environment)s, %(owner)s, COALESCE(%(internet_facing)s::boolean, false), %(os)s)
           ON CONFLICT (name) DO UPDATE SET
             environment = COALESCE(NULLIF(EXCLUDED.environment, ''), assets.environment),
             owner = COALESCE(NULLIF(EXCLUDED.owner, ''), assets.owner),
             internet_facing = COALESCE(%(internet_facing)s::boolean, assets.internet_facing),
             os = COALESCE(NULLIF(EXCLUDED.os, ''), assets.os) RETURNING id""", row).fetchone()
    conn.execute("""UPDATE assets SET environment = CASE environment WHEN '-' THEN '' ELSE environment END,
                                      owner = CASE owner WHEN '-' THEN '' ELSE owner END
                    WHERE id = %s AND '-' IN (environment, owner)""", (asset["id"],))
    conn.execute(
        """INSERT INTO installations (asset_id, product_id, version, install_type, collected) VALUES (%s, %s, %s, %s, %s)
           ON CONFLICT (asset_id, product_id) DO UPDATE SET version = EXCLUDED.version,
             install_type = EXCLUDED.install_type, collected = EXCLUDED.collected, updated_at = now()""",
        (asset["id"], product["id"], row["version"], row["install_type"], collected))


def recompute_assets(conn, names: list[str]) -> None:
    """Recompute all products of the asset so attribute changes (e.g. internet-facing) are reflected."""
    for r in conn.execute(
        """SELECT i.product_id, array_agg(i.id) AS ids FROM installations i JOIN assets a ON a.id = i.asset_id
           WHERE a.name = ANY(%s) GROUP BY i.product_id ORDER BY i.product_id""", (names,)).fetchall():
        recompute(conn, r["product_id"], r["ids"])
