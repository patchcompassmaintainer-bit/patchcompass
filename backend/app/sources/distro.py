"""Fix data from Debian / Ubuntu / Red Hat / AlmaLinux / Rocky Linux.

Fetch only the OSes used by registered assets.
"""

import io
import json
import re
import zipfile
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import httpx

from ..db import pool
from ..distro import SUPPORTED_OS, combine, package_pattern
from ..i18n import error, join, msg
from ..matching import AFFECTED, NOT_AFFECTED, OTHER_PRODUCT
from ..service import load_distro, package_names, recompute_all, upstream_verdict
from . import nvd
from .http import client, get, send

DEBIAN_URL = "https://security-tracker.debian.org/tracker/data/json"
DEBIAN_CODENAMES = {"bookworm": "debian:12", "trixie": "debian:13"}
OSV_ZIP = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"
OSV_QUERY = "https://api.osv.dev/v1/query"
REDHAT_CVE = "https://access.redhat.com/hydra/rest/securitydata/cve/{}.json"
BULK_EVERY, CVE_EVERY, UBUNTU_EVERY = "12 hours", "24 hours", "110 minutes"
WORKERS = 4

INSERT = """INSERT INTO distro_status (source, os, package, cve_id, status, fixed_version, stream, note, minor)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)"""


def sync() -> tuple[int, str]:
    with pool.connection() as conn:
        families = {r["f"] for r in conn.execute(
            """SELECT DISTINCT split_part(a.os, ':', 1) AS f FROM assets a JOIN installations i ON i.asset_id = a.id
               WHERE i.install_type = 'distro' AND a.os <> ''""")}
        templates = conn.execute("SELECT deb_packages, rpm_packages FROM products").fetchall()
    deb = re.compile(package_pattern([t for r in templates for t in r["deb_packages"]]))
    rpm = re.compile(package_pattern([t for r in templates for t in r["rpm_packages"]]))
    rhel_like = families & {"rhel", "almalinux", "rocky"}

    jobs = []
    if "debian" in families:
        jobs.append(("Debian", lambda: _bulk("debian", DEBIAN_URL, lambda b: parse_debian(json.loads(b), deb))))
    if rhel_like:
        jobs.append(("Red Hat", lambda: _bulk("osv-rhel", OSV_ZIP.format("Red%20Hat"), lambda b: parse_osv_zip(b, rpm))))
        jobs.append(("Red Hat API", lambda: _redhat(rhel_like, rpm)))
    if "almalinux" in families:
        jobs.append(("AlmaLinux", lambda: _bulk("osv-alma", OSV_ZIP.format("AlmaLinux"), lambda b: parse_osv_zip(b, rpm))))
    if "rocky" in families:
        jobs.append(("Rocky Linux", lambda: _bulk("osv-rocky", OSV_ZIP.format(quote("Rocky Linux")),
                                                  lambda b: parse_osv_zip(b, rpm))))
    if "ubuntu" in families:
        jobs.append(("Ubuntu", lambda: _ubuntu(deb)))

    count, failed = 0, []
    for name, job in jobs:
        try:
            count += job()
        except Exception as e:  # One OS failing doesn't stop the others
            failed.append(msg("error", name, error(e)))
    with pool.connection() as conn:
        recompute_all(conn)  # The next step can take over ten minutes the first time, so apply what's known first
    try:
        _discover()
    except Exception as e:
        failed.append(msg("error", "NVD", error(e)))
    with pool.connection() as conn:
        recompute_all(conn)
    if failed:
        raise RuntimeError(join(failed, "; "))
    return count, ", ".join(sorted(families))


def _bulk(source: str, url: str, parse) -> int:
    with pool.connection() as conn:
        if conn.execute("SELECT 1 FROM distro_fetches WHERE source = %s AND fetched_at > now() - %s::interval",
                        (source, BULK_EVERY)).fetchone():
            return 0
    with client() as http:
        rows = parse(get(http, url, timeout=300).content)
    if not rows:
        raise ValueError(msg("src.empty"))
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM distro_status WHERE source = %s", (source,))
        cur.executemany(INSERT, [(source, *r) for r in rows])
        _mark(cur, source, "")
    return len(rows)


def _mark(cur, source: str, key: str) -> None:
    cur.execute("""INSERT INTO distro_fetches (source, key) VALUES (%s, %s)
                   ON CONFLICT (source, key) DO UPDATE SET fetched_at = now()""", (source, key))


def _distro_installs(conn, families: set[str]) -> list[dict]:
    return conn.execute(
        """SELECT DISTINCT i.version, i.install_type, a.os, p.id AS product_id, p.cpes, p.cna_products,
                  p.deb_packages, p.rpm_packages, p.stream, p.version_scheme
           FROM installations i JOIN assets a ON a.id = i.asset_id JOIN products p ON p.id = i.product_id
           WHERE i.install_type = 'distro' AND split_part(a.os, ':', 1) = ANY(%s)""", (list(families),)).fetchall()


def _ubuntu(wanted: re.Pattern) -> int:
    """Fetch all CVEs affecting each package."""
    with pool.connection() as conn:
        targets = {(i["os"], name) for i in _distro_installs(conn, {"ubuntu"}) for name in package_names(i, i["version"], i["os"])}
        fresh = {r["key"] for r in conn.execute(
            "SELECT key FROM distro_fetches WHERE source = 'ubuntu' AND fetched_at > now() - %s::interval", (UBUNTU_EVERY,))}
    count = 0
    with client() as http:
        for os, package in sorted(targets):
            if (key := f"{os}/{package}") in fresh:
                continue
            release = os.split(":")[1]
            rows: dict[tuple, tuple] = {}
            for ecosystem in (f"Ubuntu:{release}:LTS", f"Ubuntu:Pro:{release}:LTS"):
                for vuln in _osv_query(http, ecosystem, package):
                    for cve in _cve_ids(vuln):
                        for row in parse_ubuntu(vuln, cve, wanted):
                            if row[:2] == (os, package):
                                rows[row[2]] = row
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute("DELETE FROM distro_status WHERE source = 'ubuntu' AND os = %s AND package = %s", (os, package))
                cur.executemany(INSERT, [("ubuntu", *r) for r in rows.values()])
                _mark(cur, "ubuntu", key)
            count += len(rows)
    return count


def _osv_query(http, ecosystem: str, package: str):
    body = {"package": {"name": package, "ecosystem": ecosystem}}
    while True:
        data = send(http, "POST", OSV_QUERY, json=body).json()
        # Notices bundling several CVEs in one fix (USN) duplicate the per-CVE records, so don't use them
        yield from (v for v in data.get("vulns", []) if v["id"].startswith("UBUNTU-CVE-"))
        if not (token := data.get("next_page_token")):
            return
        body["page_token"] = token


def _cve_ids(record: dict) -> set[str]:
    ids = [*(record.get("upstream") or []), *(record.get("related") or []), *(record.get("aliases") or [])]
    if record["id"].startswith("UBUNTU-CVE-"):
        ids = [record["id"].removeprefix("UBUNTU-")]
    return {i for i in ids if i.startswith("CVE-")}


def _redhat(families: set[str], wanted: re.Pattern) -> int:
    cves = _candidates("redhat", families)
    errors = 0

    def fetch(cve: str):
        try:
            data = get(http, REDHAT_CVE.format(cve)).json()
            data = json.loads(data) if isinstance(data, str) else data  # Some CVEs return JSON wrapped in a string (CVE-2026-114938)
            return cve, data if isinstance(data, dict) else None
        except httpx.HTTPStatusError as e:
            return cve, {} if e.response.status_code == 404 else None
        except Exception:
            return cve, None

    with client() as http, ThreadPoolExecutor(WORKERS) as threads:
        for cve, data in threads.map(fetch, cves):
            if data is None:
                errors += 1  # Keep the previous data and refetch next time
                continue
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute("DELETE FROM distro_status WHERE source = 'redhat' AND cve_id = %s", (cve,))
                cur.executemany(INSERT, [("redhat", *r) for r in parse_redhat(data, cve, wanted)])
                _mark(cur, "redhat", cve)
    if errors:
        raise RuntimeError(msg("src.cves_failed", errors, len(cves)))
    return len(cves)


def _discover() -> None:
    """Link CVEs that NVD search doesn't find but the OS marks affected to the product."""
    found: dict[str, set[int]] = {}
    with pool.connection() as conn:
        for i in _distro_installs(conn, set(SUPPORTED_OS)):
            linked = {r["cve_id"] for r in conn.execute(
                "SELECT cve_id FROM product_vulnerabilities WHERE product_id = %s", (i["product_id"],))}
            data = load_distro(conn, i, [i])
            for cve in data.by_cve.keys() - linked:
                verdict, _ = data.evaluate(i["version"], i["os"], cve)
                # Exclude vulnerabilities introduced in a newer cycle; they aren't in the cycle in use
                if combine(OTHER_PRODUCT, verdict, i["version"], data.releases).status == AFFECTED:
                    found.setdefault(cve, set()).add(i["product_id"])
        # Not updated by NVD product search, so refetch score and other changes here
        stale = [r["cve_id"] for r in conn.execute(
            """SELECT v.cve_id FROM vulnerabilities v WHERE v.fetched_at < now() - interval '1 day'
               AND EXISTS (SELECT 1 FROM product_vulnerabilities pv WHERE pv.cve_id = v.cve_id AND pv.via = 'distro')
               ORDER BY v.fetched_at LIMIT 100""")]
        for r in conn.execute("SELECT cve_id FROM vulnerabilities WHERE nvd_status = 'Rejected' AND cve_id = ANY(%s)", (list(found),)):
            del found[r["cve_id"]]
        stored = {r["cve_id"] for r in conn.execute("SELECT cve_id FROM vulnerabilities WHERE cve_id = ANY(%s)", (list(found),))}
    with client() as http:
        for cve in stale:
            row = nvd.fetch_cve(http, cve)
            with pool.connection() as conn:
                if row and row["nvd_status"] == "Rejected":
                    nvd.reject(conn, [cve])
                elif row:  # Treat an empty response as a transient error and keep the current data
                    conn.execute(nvd.UPSERT, row)
        for cve, products in sorted(found.items(), reverse=True):
            row = None if cve in stored else nvd.fetch_cve(http, cve)
            if cve not in stored and (row is None or row["nvd_status"] == "Rejected"):
                continue
            with pool.connection() as conn:
                if row:
                    conn.execute(nvd.UPSERT, row)
                for product in products:
                    conn.execute("""INSERT INTO product_vulnerabilities (product_id, cve_id, via) VALUES (%s, %s, 'distro')
                                    ON CONFLICT DO NOTHING""", (product, cve))


def _candidates(source: str, families: set[str]) -> list[str]:
    """Narrow down to CVEs that may affect per upstream data."""
    found = set()
    with pool.connection() as conn:
        for i in _distro_installs(conn, families):
            releases = load_distro(conn, i, []).releases
            for v in conn.execute(
                """SELECT v.cve_id, v.published, v.configurations, v.affected FROM product_vulnerabilities pv
                   JOIN vulnerabilities v USING (cve_id)
                   WHERE pv.product_id = %s AND NOT EXISTS (
                     SELECT 1 FROM distro_fetches f WHERE f.source = %s AND f.key = v.cve_id
                       AND f.fetched_at > now() - %s::interval)""", (i["product_id"], source, CVE_EVERY)):
                if upstream_verdict(i, v, i, releases).status != NOT_AFFECTED:
                    found.add(v["cve_id"])
    return sorted(found)


# ---- Parsing. Returns (os, package, cve, status, fixed_version, stream, note, minor) ----

def parse_debian(data: dict, wanted: re.Pattern) -> list[tuple]:
    rows = []
    for package, cves in data.items():
        if not wanted.fullmatch(package):
            continue
        for cve, info in cves.items():
            if not cve.startswith("CVE-"):
                continue
            for codename, r in info.get("releases", {}).items():
                if not (os := DEBIAN_CODENAMES.get(codename)):
                    continue
                fixed, minor = r.get("fixed_version"), r.get("urgency") == "unimportant"
                if r["status"] == "resolved" and fixed == "0":
                    status, fixed = "not_affected", None
                elif r["status"] == "resolved" and fixed:
                    status = "fixed"
                else:
                    status, fixed = ("affected" if r["status"] == "open" else "unknown"), None
                note = msg("note.debian_minor") if minor else msg("note.nodsa") if "nodsa" in r else ""
                rows.append((os, package, cve, status, fixed, None, note if status == "affected" else "", minor))
    return rows


def _fixed(affected: dict) -> str | None:
    return next((e["fixed"] for r in affected.get("ranges", []) for e in r["events"] if "fixed" in e), None)


def parse_ubuntu(data: dict, cve: str, wanted: re.Pattern) -> list[tuple]:
    """If both standard support and Ubuntu Pro exist, prefer standard support."""
    best: dict[tuple, tuple] = {}
    for a in data.get("affected", []):
        m = re.fullmatch(r"Ubuntu:(Pro:)?(\d+\.\d+)(?::LTS)?", a["package"]["ecosystem"])
        package = a["package"]["name"]
        if not m or m[2] not in SUPPORTED_OS["ubuntu"] or not wanted.fullmatch(package):
            continue
        fixed, pro = _fixed(a), bool(m[1])
        rank = (fixed is not None, not pro)
        key = (f"ubuntu:{m[2]}", package)
        row = (*key, cve, "fixed" if fixed else "affected", fixed, None, msg("note.ubuntu_pro") if pro and fixed else "", False)
        if key not in best or rank > best[key][0]:
            best[key] = (rank, row)
    return [row for _, row in best.values()]


_RPM_ECOSYSTEM = re.compile(r"(Red Hat:enterprise_linux|AlmaLinux|Rocky Linux):(\d+)(?:\.\d+)?(?:::.*)?")
_RPM_OS = {"Red Hat:enterprise_linux": "rhel", "AlmaLinux": "almalinux", "Rocky Linux": "rocky"}


def parse_osv_zip(content: bytes, wanted: re.Pattern) -> list[tuple]:
    rows = set()
    with zipfile.ZipFile(io.BytesIO(content)) as z:
        for name in z.namelist():
            record = json.loads(z.read(name))
            if record.get("withdrawn"):
                continue
            cves = _cve_ids(record)
            for a in record.get("affected", []) if cves else []:
                m = _RPM_ECOSYSTEM.fullmatch(a["package"]["ecosystem"])
                if not m or not wanted.fullmatch(a["package"]["name"]) or not (fixed := _fixed(a)):
                    continue
                os = f"{_RPM_OS[m[1]]}:{m[2]}"
                rows |= {(os, a["package"]["name"], c, "fixed", fixed, None, "", False) for c in cves}
    return sorted(rows, key=str)


_REDHAT_STATE = {"Not affected": "not_affected", "Affected": "affected", "Will not fix": "affected",
                 "Fix deferred": "affected", "Out of support scope": "affected"}
_REDHAT_NOTE = {"Will not fix": msg("note.wontfix"), "Fix deferred": msg("note.deferred"),
                "Out of support scope": msg("note.out_of_scope")}


def parse_redhat(data: dict, cve: str, wanted: re.Pattern) -> list[tuple]:
    rows = []
    for s in data.get("package_state") or []:
        m = re.fullmatch(r"Red Hat Enterprise Linux (\d+)", s["product_name"])
        module, _, package = s["package_name"].rpartition("/")  # "nginx:1.24/nginx"
        stream = module.partition(":")[2] or None
        if m and m[1] in SUPPORTED_OS["rhel"] and wanted.fullmatch(package):
            state = s["fix_state"]
            rows.append((f"rhel:{m[1]}", package, cve, _REDHAT_STATE.get(state, "unknown"), None, stream,
                         _REDHAT_NOTE.get(state, ""), False))
    return rows
