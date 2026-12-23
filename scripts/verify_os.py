"""Checks the results for OS packages against the OVAL data each OS publishes.

1. In a test environment, import the --csv output and wait for the OS fix data to be fetched.
2. docker compose run --rm -T -v "$PWD/scripts:/scripts:ro" -e PYTHONPATH=/srv api python /scripts/verify_os.py [product...]
   Give product slugs to measure only those products (e.g. openjdk).

OVAL and the data used for judgement come from the same provider. What this verifies is the correctness of importing,
CVE linking and version comparison, not the correctness of the provider's data itself.
"""

import bz2
import html
import re
import sys

from app.db import pool
from app.distro import deb_compare, rpm_compare
from app.service import judge, load_distro, load_vulns
from app.sources.http import client, get

# OS: (OVAL, [(product, package name in OVAL, early version)]). Modules are written like "nginx:1.22/nginx"
TARGETS = {
    "ubuntu:22.04": ("https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2", [
        ("nginx", "nginx", "1.18.0-6ubuntu14"), ("openssl", "openssl", "3.0.2-0ubuntu1"), ("openssh", "openssh", "1:8.9p1-3"),
        ("apache-httpd", "apache2", "2.4.52-1ubuntu4"), ("postgresql", "postgresql-14", "14.2-1ubuntu1"),
        ("redis", "redis", "5:6.0.16-1ubuntu1"), ("php", "php8.1", "8.1.2-1ubuntu2"), ("haproxy", "haproxy", "2.4.14-1ubuntu1"),
        ("mysql", "mysql-8.0", "8.0.28-0ubuntu4"), ("nodejs", "nodejs", "12.22.9~dfsg-1ubuntu3"),
        ("rabbitmq", "rabbitmq-server", "3.9.13-1"), ("openjdk", "openjdk-8", "8u342-b07-0ubuntu1~22.04"),
        ("openjdk", "openjdk-lts", "11.0.15+10-0ubuntu0.22.04.1"), ("openjdk", "openjdk-17", "17.0.3+7-0ubuntu0.22.04.1"),
        ("openjdk", "openjdk-21", "21.0.1+12-2~22.04")]),
    "ubuntu:24.04": ("https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2", [
        ("nginx", "nginx", "1.24.0-2ubuntu7"), ("openssl", "openssl", "3.0.13-0ubuntu3"),
        ("openssh", "openssh", "1:9.6p1-3ubuntu13"), ("apache-httpd", "apache2", "2.4.58-1ubuntu8"),
        ("postgresql", "postgresql-16", "16.2-1ubuntu4"), ("redis", "redis", "5:7.0.15-1build2"),
        ("php", "php8.3", "8.3.6-0maysync1"), ("haproxy", "haproxy", "2.8.5-1ubuntu3"),
        ("mysql", "mysql-8.0", "8.0.36-2ubuntu3"), ("openjdk", "openjdk-8", "8u412-ga-1~24.04.2"),
        ("openjdk", "openjdk-lts", "11.0.24+8-1ubuntu3~24.04.1"), ("openjdk", "openjdk-17", "17.0.12+7-1ubuntu2~24.04"),
        ("openjdk", "openjdk-21", "21.0.4+7-1ubuntu2~24.04")]),
    "debian:12": ("https://www.debian.org/security/oval/oval-definitions-bookworm.xml.bz2", [
        ("nginx", "nginx", "1.22.1-9"), ("openssl", "openssl", "3.0.9-1"), ("openssh", "openssh", "1:9.2p1-2"),
        ("apache-httpd", "apache2", "2.4.57-2"), ("postgresql", "postgresql-15", "15.3-0+deb12u1"),
        ("redis", "redis", "5:7.0.11-1"), ("php", "php8.2", "8.2.5-2"), ("haproxy", "haproxy", "2.6.12-1"),
        ("mariadb", "mariadb", "1:10.11.3-1"), ("tomcat", "tomcat10", "10.1.6-1"), ("nodejs", "nodejs", "18.13.0+dfsg1-1"),
        ("openjdk", "openjdk-17", "17.0.7+7-1~deb12u1")]),
    "debian:13": ("https://www.debian.org/security/oval/oval-definitions-trixie.xml.bz2", [
        ("nginx", "nginx", "1.26.3-3"), ("openssl", "openssl", "3.5.0-1"), ("openssh", "openssh", "1:10.0p1-5"),
        ("apache-httpd", "apache2", "2.4.65-2"), ("postgresql", "postgresql-17", "17.5-1"), ("redis", "redis", "5:8.0.2-3"),
        ("php", "php8.4", "8.4.11-1"), ("haproxy", "haproxy", "3.0.11-1"), ("mariadb", "mariadb", "1:11.8.2-1"),
        ("tomcat", "tomcat11", "11.0.6-1"), ("nodejs", "nodejs", "20.19.2+dfsg-1"),
        ("rabbitmq", "rabbitmq-server", "4.0.5-6"), ("openjdk", "openjdk-21", "21.0.8+9-1"),
        ("openjdk", "openjdk-25", "25.0.1+8-1~deb13u1")]),
    "almalinux:8": ("https://security.almalinux.org/oval/org.almalinux.alsa-8.xml.bz2", [
        ("openssl", "openssl", "1:1.1.1k-4.el8"), ("openssh", "openssh", "8.0p1-10.el8"), ("haproxy", "haproxy", "1.8.27-2.el8"),
        ("apache-httpd", "httpd:2.4/httpd", "2.4.37-41.module_el8.5.0+2576+c8e0c271.alma"),
        ("nginx", "nginx:1.14/nginx", "1:1.14.1-9.module_el8.3.0+2165+af250afe.alma"),
        ("nginx", "nginx:1.20/nginx", "1:1.20.0-2.module_el8.5.0+2575+1b759a19.alma"),
        ("php", "php:7.2/php", "7.2.24-1.module_el8.3.0+2010+7c76a223"),
        ("php", "php:7.4/php", "7.4.19-1.module_el8.5.0+2578+cc873159"),
        ("nodejs", "nodejs:14/nodejs", "1:14.17.5-1.module_el8.4.0+2536+e2879e58"),
        ("nodejs", "nodejs:16/nodejs", "1:16.8.0-1.module_el8.5.0+2591+fdab02ff"),
        ("postgresql", "postgresql:10/postgresql", "10.17-2.module_el8.5.0+2551+8dca950a"),
        ("postgresql", "postgresql:13/postgresql", "13.3-2.module_el8.5.0+2546+e924f9ed"),
        ("mariadb", "mariadb:10.3/mariadb", "3:10.3.28-1.module_el8.3.0+2177+7adc332a"),
        ("mysql", "mysql:8.0/mysql", "8.0.26-1.module_el8.4.0+2532+b8928c02"),
        ("redis", "redis:6/redis", "6.0.9-5.module_el8.4.0+2584+1bb0d2aa")]),
    "almalinux:9": ("https://security.almalinux.org/oval/org.almalinux.alsa-9.xml.bz2", [
        ("nginx", "nginx", "1:1.20.1-10.el9.alma"), ("openssl", "openssl", "1:3.0.1-20.el9_0"),
        ("openssh", "openssh", "8.7p1-8.el9"), ("apache-httpd", "httpd", "2.4.51-7.el9_0"),
        ("postgresql", "postgresql", "13.5-1.el9"), ("redis", "redis", "6.2.6-1.el9"), ("php", "php", "8.0.13-1.el9"),
        ("haproxy", "haproxy", "2.4.7-2.el9_0"), ("mariadb", "mariadb", "3:10.5.13-2.el9"),
        ("mysql", "mysql", "8.0.28-1.el9"), ("nodejs", "nodejs", "1:16.14.0-4.el9_0"),
        ("nginx", "nginx:1.22/nginx", "1:1.22.1-3.module_el9.2.0+20+2a475c1b.alma"),
        ("nginx", "nginx:1.24/nginx", "1:1.24.0-1.module_el9.4.0+64+540c7647.alma.1"),
        ("php", "php:8.1/php", "8.1.14-1.module_el9.2.0+24+ca6bd7c2"), ("php", "php:8.2/php", "8.2.13-1.module_el9.4.0+65+49ff6472"),
        ("nodejs", "nodejs:18/nodejs", "1:18.12.1-1.module_el9.1.0+16+91bc168f"),
        ("nodejs", "nodejs:20/nodejs", "1:20.11.1-1.module_el9.3.0+88+29afeaa2"),
        ("postgresql", "postgresql:15/postgresql", "15.2-1.module_el9.2.0+22+09653793"),
        ("postgresql", "postgresql:16/postgresql", "16.1-1.module_el9.4.0+66+eb9878bc"),
        ("mariadb", "mariadb:10.11/mariadb", "3:10.11.6-1.module_el9.4.0+98+2f9e4da4"),
        ("redis", "redis:7/redis", "7.0.12-2.module_el9.3.0+56+d6a17771"),
        ("openjdk", "java-1.8.0-openjdk", "1:1.8.0.342.b07-1.el9_0"), ("openjdk", "java-11-openjdk", "1:11.0.16.0.8-1.el9_0"),
        ("openjdk", "java-17-openjdk", "1:17.0.4.0.8-2.el9_0"), ("openjdk", "java-21-openjdk", "1:21.0.1.0.12-2.el9.alma.1")]),
    "rhel:9": ("https://security.access.redhat.com/data/oval/v2/RHEL9/rhel-9.oval.xml.bz2", [
        ("nginx", "nginx", "1:1.20.1-10.el9"), ("openssl", "openssl", "1:3.0.1-20.el9_0"),
        ("openssh", "openssh", "8.7p1-8.el9"), ("apache-httpd", "httpd", "2.4.51-7.el9_0"),
        ("postgresql", "postgresql", "13.5-1.el9"), ("redis", "redis", "6.2.6-1.el9"), ("php", "php", "8.0.13-1.el9"),
        ("haproxy", "haproxy", "2.4.7-2.el9_0"), ("mariadb", "mariadb", "3:10.5.13-2.el9"),
        ("mysql", "mysql", "8.0.28-1.el9"), ("nodejs", "nodejs", "1:16.14.0-4.el9_0"),
        ("openjdk", "java-1.8.0-openjdk", "1:1.8.0.332.b09-1.el9_0"), ("openjdk", "java-11-openjdk", "1:11.0.15.0.10-1.el9_0"),
        ("openjdk", "java-17-openjdk", "1:17.0.3.0.7-1.el9_0"), ("openjdk", "java-21-openjdk", "1:21.0.1.0.12-2.el9")]),
}


def ubuntu(block: str):
    cve = re.search(r"<title>(CVE-[\d-]+) on", block)
    found = re.findall(r"""comment="(\S+) source package in \S+?, (?:is affected and has been fixed \(note: '([^']+)'\)"""
                       r"|(?:might be|is) affected)", block)
    return [cve[1]] if cve else [], found


def debian(block: str):
    cve = re.search(r"<title>(CVE-[\d-]+) ", block)
    if "DPKG is earlier than 0\"" in block:  # both "not fixed" and "not affected" are written this way and cannot be told apart
        return [], []
    return [cve[1]] if cve else [], re.findall(r'comment="(\S+) DPKG is earlier than ([^"]+)"', block)


def rpm(block: str):
    module = re.search(r'comment="Module (\S+) is enabled"', block)
    prefix = f"{module[1]}/" if module else ""
    return (sorted(set(re.findall(r'ref_id="(CVE-[\d-]+)"', block))),
            [(prefix + p, v) for p, v in re.findall(r'comment="(\S+) is earlier than ([^"]+)"', block)])


PARSERS = {"ubuntu": ubuntu, "debian": debian, "almalinux": rpm, "rhel": rpm}


def load_truth(text: str, parse) -> dict[str, dict[str, set]]:
    truth: dict[str, dict[str, set]] = {}
    for block in html.unescape(text).split("<definition ")[1:]:
        cves, packages = parse(block)
        for package, fixed in packages:
            for cve in cves:
                truth.setdefault(package, {}).setdefault(cve, set()).add(fixed or None)
    return truth


def verify(conn, os: str, oval: str, products: list) -> tuple[int, int]:
    older = deb_compare if os.startswith(("ubuntu", "debian")) else rpm_compare
    truth, total, matched = None, 0, 0
    for slug, package, version in products:
        product = conn.execute("SELECT * FROM products WHERE slug = %s", (slug,)).fetchone()
        inst = {"version": version, "install_type": "distro", "os": os, "internet_facing": False}
        os_data = load_distro(conn, product, [inst])
        if not product["nvd_synced_at"] or not any(k[0] == os for k in os_data.known):
            print(f"{os:12} {package:24} skipped: not fetched yet")
            continue
        if truth is None:
            with client() as http:
                truth = load_truth(bz2.decompress(get(http, oval, timeout=300).content).decode(), PARSERS[os.split(":")[0]])
        ours = {r["cve"]: r["status"] for r in judge(product, load_vulns(conn, product["id"]), os_data, inst)}
        listed = truth.get(package, {})
        expected = {c for c, fixes in listed.items() if any(f is None or older(version, f) < 0 for f in fixes)}
        hit = {c for c in expected if ours.get(c) == "affected"}
        unknown = sorted(c for c in expected if ours.get(c) == "unknown")
        wrong = sorted(c for c, s in ours.items() if s == "affected" and c in listed and c not in expected)
        unlisted = [c for c, s in ours.items() if s == "affected" and c not in listed]
        print(f"{os:12} {package:24} {version[:24]:24} truth {len(expected):3}  matched {len(hit):3}  undetermined {unknown}  "
              f"excluded {sorted(expected - hit - set(unknown))}  false positives {wrong}  affected not in OVAL {len(unlisted)}")
        total, matched = total + len(expected), matched + len(hit)
    return total, matched


def main() -> int:
    only = {a for a in sys.argv[1:] if not a.startswith("-")}
    targets = {os: (oval, [t for t in products if not only or t[0] in only]) for os, (oval, products) in TARGETS.items()}
    if "--csv" in sys.argv:
        print("asset,product,version,install_type,os")
        for os, (_, products) in targets.items():
            for slug, package, version in products:
                print(f"verify-{os.replace(':', '-')}/{package.split('/')[0].replace(':', '-')},{slug},{version},distro,{os}")
        return 0
    pool.open(wait=True)
    checked = 0
    with pool, pool.connection() as conn:
        for os, (oval, products) in targets.items():
            if not products:
                continue
            total, matched = verify(conn, os, oval, products)
            print(f"{os:12} total: truth {total}, matched {matched}\n")
            checked += total
    return 0 if checked else 1


if __name__ == "__main__":
    sys.exit(main())
