"""Measures matching accuracy against the vendors' official vulnerability lists.

  docker compose run --rm -T -v "$PWD/scripts:/scripts:ro" -e PYTHONPATH=/srv api python /scripts/verify_accuracy.py [product...]

The products must be registered as assets and their NVD data fetched. Give product slugs to measure only those products.
Exits with status 1 if anything is missed.
"""

import functools
import html
import re
import sys

from app.db import pool
from app.service import load_distro, upstream_verdict
from app.sources.http import client, get
from app.versions import compare, java

TARGETS = {
    "nginx": ["1.24.0", "1.26.2", "1.28.0", "1.30.4", "1.30.9", "1.31.5"],
    "tomcat": ["9.0.50", "9.0.98", "9.0.110", "9.0.124", "9.0.125"],
    "postgresql": ["13.14", "13.20", "16.4", "17.2"],
    "apache-httpd": ["2.4.49", "2.4.57", "2.4.62", "2.4.66"],
    "openssl": ["1.1.1k", "3.0.7", "3.0.15", "3.2.1", "3.5.0"],
    "nodejs": ["18.17.0", "20.11.0", "22.12.0", "24.5.0"],
    # Some are written as 1.8.0_462 or jdk-17.0.16 to check the different notations too
    "openjdk": ["8u392", "1.8.0_462", "8u502", "11.0.21", "11.0.28", "17.0.9", "jdk-17.0.16", "17.0.20", "21.0.1+12-LTS",
                "21.0.8", "25.0.1"],
}


def text(page: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))


def between(v, lo, hi):
    return compare(v, lo) >= 0 and compare(v, hi) <= 0


def nginx(http, version):
    page = text(get(http, "https://nginx.org/en/security_advisories.html").text)
    for m in re.finditer(r"(CVE-\d{4}-\d+)\s+Not vulnerable: (.*?) Vulnerable: ([\d., -]+)", page):
        fixed = re.findall(r"([\d.]+)\+", m[2])
        in_range = any(between(version, *(r.strip().split("-") * 2)[:2]) for r in m[3].split(",") if r.strip())
        patched = any(f.rsplit(".", 1)[0] == version.rsplit(".", 1)[0] and compare(version, f) >= 0 for f in fixed)
        yield m[1], in_range and not patched


def tomcat(http, version):
    page = get(http, f"https://tomcat.apache.org/security-{version.split('.')[0]}.html").text
    page = page.rsplit("Not a vulnerability in Tomcat", 1)[0]
    # Split at each "Severity: title <a>CVE</a>" heading. Other CVEs mentioned in the text or title are ignored
    for section in re.split(r"<strong>\s*(?:Critical|Important|Moderate|Low):", page)[1:]:
        cves = re.findall(r"<a[^>]*>\s*(CVE-\d{4}-\d+)\s*</a>", section.split("</p>", 1)[0])
        affects = re.search(r"Affects: ([\w.-]+)(?: to ([\w.-]+))?", text(section))
        for cve in cves if affects else []:
            yield cve, between(version, affects[1], affects[2] or affects[1])


def postgresql(http, version):
    major = version.split(".")[0]
    page = get(http, f"https://www.postgresql.org/support/security/{major}/").text
    for row in re.findall(r"<tr>(.*?)</tr>", page.split("<tbody", 1)[1], re.S):
        cells = [text(c) for c in re.findall(r"<td.*?>(.*?)</td>", row, re.S)]
        cve = re.search(r"CVE-\d{4}-\d+", cells[0]) if len(cells) >= 3 else None
        fixed = [f for f in re.findall(r"\d+\.\d+", cells[2]) if f.split(".")[0] == major] if cve else []
        if fixed:
            yield cve[0], compare(version, fixed[0]) < 0


def apache_httpd(http, version):
    page = get(http, "https://httpd.apache.org/security/vulnerabilities_24.html").text
    for section in page.split('<h3 id="')[1:]:
        cve = re.match(r"CVE-\d{4}-\d+", section)
        affects = re.search(r'Affects</td><td class="cve-value">([^<]*)', section)
        if cve and affects and "on Windows" not in text(section.split("Acknowledgements", 1)[0]):
            yield cve[0], _in_httpd_range(version, html.unescape(affects[1]).strip())


def _in_httpd_range(version, spec):
    """Ranges are written as "2.4.0 through 2.4.59", "before 2.4.55", "<=2.4.53", "2.4.1, 2.4.2" and so on."""
    if re.search(r"[<>]", spec):
        ops = {"<=": lambda c: c <= 0, "<": lambda c: c < 0, ">=": lambda c: c >= 0, ">": lambda c: c > 0}
        return all(ops[op](compare(version, v)) != bool(no) for no, op, v in re.findall(r"(!?)([<>]=?)\s*([\d.]+)", spec))
    if m := re.fullmatch(r"([\d.]*)\s*(through|before) ([\d.]+)", spec):
        upper = compare(version, m[3])
        return (not m[1] or compare(version, m[1]) >= 0) and (upper < 0 or (m[2] == "through" and upper == 0))
    return version in re.split(r",\s*", spec)


def openssl(http, version):
    line = re.match(r"\d+\.\d+(?:\.\d+)?" if version.startswith("1") else r"\d+\.\d+", version)[0]
    page = get(http, f"https://openssl-library.org/news/vulnerabilities-{line}/").text
    for section in re.split(r'<h2 id="', page)[1:]:
        cve = re.match(r"CVE-\d{4}-\d+", section)
        ranges = re.findall(r"from ([\w.]+) before ([\w.]+)", text(section))
        if cve and ranges:
            yield cve[0], any(compare(version, lo) in (0, 1) and compare(version, hi) == -1 for lo, hi in ranges)


def nodejs(http, version):
    major = version.split(".")[0]
    for v in get(http, "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json").json().values():
        if v.get("affectedEnvironments") == ["win32"]:
            continue
        lines = [x.strip().split(".")[0] for x in (v.get("vulnerable") or "").split("||")]
        fixed = [f for f in re.findall(r"\^\s*([\d.]+)", v.get("patched") or "") if f.split(".")[0] == major]
        for cve in v.get("cve") or []:
            yield cve, major in lines and not any(compare(version, f) >= 0 for f in fixed)


OPENJDK = "https://openjdk.org/groups/vulnerability/advisories/"


@functools.cache
def openjdk_advisories(http) -> list[tuple[dict, list[str], list[list[str]]]]:
    """(last affected version per line, table lines, table rows) of each advisory, given as "8u392, and earlier" and per-line marks (•)."""
    out = []
    for day in sorted(set(re.findall(r'href="(\d{4}-\d{2}-\d{2})"', get(http, OPENJDK).text))):
        page = get(http, OPENJDK + day).text
        listed = {java(v).split(".")[0]: java(v) for v in
                  re.findall(r"\d[\w.]*", re.search(r"affected versions are (.*?) and earlier", text(page))[1])}
        table = page.split('id="risk-matrix"', 1)[1].split("</table>", 1)[0]  # skip the OpenJFX table
        rows = re.findall(r"<tr>(.*?)</tr>", table, re.S)
        lines = [text(h).strip() for h in re.findall(r"<th[^>]*>(.*?)</th>", rows[1], re.S)][3:]
        out.append((listed, lines, [[text(c).strip() for c in re.findall(r"<td[^>]*>(.*?)</td>", r, re.S)] for r in rows[2:]]))
    return out


def openjdk(http, version):
    v = java(version)
    line = v.split(".")[0]
    for listed, lines, rows in openjdk_advisories(http):
        if line not in lines or line not in listed:
            continue  # this advisory did not assess the line in use
        for cells in rows:
            yield cells[0], bool(cells[3 + lines.index(line)]) and compare(v, listed[line]) <= 0


def main() -> int:
    missed_total = 0
    only = set(sys.argv[1:])
    pool.open(wait=True)
    with pool, client() as http, pool.connection() as conn:
        for slug, versions in TARGETS.items():
            if only and slug not in only:
                continue
            product = conn.execute("SELECT * FROM products WHERE slug = %s", (slug,)).fetchone()
            vulns = {r["cve_id"]: r for r in conn.execute(
                """SELECT v.* FROM vulnerabilities v JOIN product_vulnerabilities pv USING (cve_id)
                   WHERE pv.product_id = %s""", (product["id"],))}
            releases = load_distro(conn, product, []).releases
            for version in versions:
                truth: dict[str, bool] = {}
                for cve, affected in globals()[slug.replace("-", "_")](http, version):
                    truth[cve] = truth.get(cve, False) or affected
                inst = {"version": version, "install_type": "upstream"}
                judged = {c: upstream_verdict(product, v, inst, releases).status for c, v in vulns.items()}
                ours = {c: judged.get(c, "missing") for c in truth}
                rest = sum(s == "unknown" for c, s in judged.items() if c not in truth)
                expected = {c for c, a in truth.items() if a}
                missed = sorted(c for c in expected if ours[c] in ("not_affected", "missing"))
                unknown = sorted(c for c in expected if ours[c] == "unknown")
                extra = sorted(c for c in truth if not truth[c] and ours[c] == "affected")
                missed_total += len(missed)
                print(f"{slug:13}{version:9} truth {len(expected):3}/{len(truth):3}  "
                      f"matched {len(expected) - len(missed) - len(unknown):3}  missed {missed}  undetermined {unknown}  "
                      f"false positives {extra}  undetermined not in list {rest}")
    return 1 if missed_total else 0


if __name__ == "__main__":
    sys.exit(main())
