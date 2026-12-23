"""KEV / EPSS / endoflife.date / JVN imports."""

import csv
import gzip
import io
import logging
import re

from defusedxml import ElementTree

from ..db import pool
from ..distro import SUPPORTED_OS
from ..i18n import msg
from ..service import recompute_all
from .http import client, get

log = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EOL_URL = "https://endoflife.date/api/v1/products/{}/"
OS_EOL_SLUGS = {"ubuntu": "ubuntu", "debian": "debian", "rhel": "rhel", "almalinux": "almalinux", "rocky": "rocky-linux"}
JVN_FEEDS = {"JVN": "https://jvn.jp/rss/jvn.rdf", "JVNDB": "https://jvndb.jvn.jp/ja/rss/jvndb_new.rdf"}


def sync_kev() -> tuple[int, str]:
    with client() as http:
        data = get(http, KEV_URL).json()
    rows = [(v["cveID"], v["dateAdded"], v.get("dueDate") or None, v.get("requiredAction"),
             v.get("knownRansomwareCampaignUse") == "Known") for v in data["vulnerabilities"]]
    if not rows:
        raise ValueError(msg("src.kev_empty"))
    with pool.connection() as conn:
        conn.execute("DELETE FROM kev")
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO kev VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING", rows)
        recompute_all(conn)
    return len(rows), data.get("catalogVersion", "")


def sync_epss() -> tuple[int, str]:
    with client() as http:
        text = gzip.decompress(get(http, EPSS_URL).content).decode()
    header, _, body = text.partition("\n")
    rows = [(r["cve"], float(r["epss"]), float(r["percentile"])) for r in csv.DictReader(io.StringIO(body))]
    if not rows:
        raise ValueError(msg("src.epss_empty"))
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM epss")
        with cur.copy("COPY epss (cve_id, score, percentile) FROM STDIN") as copy:
            for row in rows:
                copy.write_row(row)
        recompute_all(conn)
    return len(rows), header.lstrip("#")


def save_releases(http, product: dict) -> int:
    rows = []
    for i, r in enumerate(get(http, EOL_URL.format(product["eol_slug"])).json()["result"]["releases"]):
        latest = r.get("latest") or {}
        rows.append((product["id"], r["name"], r.get("releaseDate"), latest.get("name"), latest.get("date"),
                     bool(r.get("isEol")), r.get("eolFrom"), latest.get("link"), i))
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM releases WHERE product_id = %s", (product["id"],))
        cur.executemany("INSERT INTO releases VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)", rows)
    return len(rows)


EOL_FULL_URL = "https://endoflife.date/api/v1/products/full"


def sync_eol() -> tuple[int, str]:
    from ..lookup import link_eol, save_directory  # Avoid circular import

    count, failed = 0, []
    try:  # List for choosing products not in the catalog. If unavailable, keep updating each product's releases
        with client() as http:
            listed = get(http, EOL_FULL_URL).json()["result"]
        with pool.connection() as conn:
            save_directory(conn, listed)
            link_eol(conn, listed)  # Products added by search not yet linked to release data
    except Exception:
        log.warning("eol: product directory is unavailable", exc_info=True)
        failed.append("products/full")
    with pool.connection() as conn:
        products = conn.execute("SELECT id, eol_slug FROM products WHERE eol_slug IS NOT NULL").fetchall()
    with client() as http:
        for p in products:
            try:
                count += save_releases(http, p)
            except Exception:  # One product failing doesn't stop the others. Failures are reported at the end
                failed.append(p["eol_slug"])
        for family, slug in OS_EOL_SLUGS.items():
            try:
                releases = get(http, EOL_URL.format(slug)).json()["result"]["releases"]
            except Exception:
                failed.append(slug)
                continue
            with pool.connection() as conn, conn.cursor() as cur:
                cur.executemany(
                    """INSERT INTO os_releases VALUES (%s, %s, %s) ON CONFLICT (os) DO UPDATE SET
                       eol_date = EXCLUDED.eol_date, is_eol = EXCLUDED.is_eol""",
                    [(f"{family}:{r['name']}", r.get("eolFrom"), bool(r.get("isEol"))) for r in releases
                     if r["name"] in SUPPORTED_OS[family]])
    if failed:
        raise RuntimeError(msg("src.failed_products", ", ".join(failed)))
    return count, msg("src.products", len(products))


_NS = {"rss": "http://purl.org/rss/1.0/", "dc": "http://purl.org/dc/elements/1.1/",
       "dcterms": "http://purl.org/dc/terms/"}


def parse_jvn(source: str, xml: bytes) -> list[tuple]:
    rows = []
    for item in ElementTree.fromstring(xml).findall("rss:item", _NS):
        def text(tag, item=item):
            return (item.findtext(tag, "", _NS) or "").strip()

        link = text("rss:link")
        if not link.startswith("https://"):
            continue
        content = " ".join([*item.itertext(), *(v for e in item.iter() for v in e.attrib.values())])
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", content)))
        rows.append((link, source, text("rss:title"), text("rss:description"), link,
                     text("dcterms:modified") or text("dc:date") or None, cves))
    return rows


def sync_jvn() -> tuple[int, str]:
    rows, failed = [], []
    with client() as http:
        for source, url in JVN_FEEDS.items():
            try:
                rows += parse_jvn(source, get(http, url).content)
            except Exception as e:
                failed.append(f"{source}: {e}")
    with pool.connection() as conn, conn.cursor() as cur:
        cur.executemany(
            """INSERT INTO advisories VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO UPDATE SET
               title = EXCLUDED.title, description = EXCLUDED.description,
               published = EXCLUDED.published, cve_ids = EXCLUDED.cve_ids""", rows)
    if failed:
        raise RuntimeError("; ".join(failed))
    return len(rows), ""
