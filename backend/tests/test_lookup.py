"""Lookup of any product."""

from app import lookup

NAMES = [f"cpe:2.3:a:{n}:1.{i}:*:*:*:*:*:*:*" for n, c in (
    ("elastic:elasticsearch", 3), ("elasticsearch:kibana", 5), ("wp:elasticsearch_plugin", 9)) for i in range(c)]


def cve(cve_id, vendor, product):
    return {"id": cve_id, "affected": [{"affectedData": [{"vendor": vendor, "product": product}]}]}


def test_rank_puts_exact_names_first():
    rows = lookup.rank([*NAMES, "cpe:2.3:h:x:elasticsearch:-:*:*:*:*:*:*:*"], "Elasticsearch")
    assert [(r["cpe"], r["exact"], r["versions"]) for r in rows] == [
        ("elastic:elasticsearch", True, 3), ("wp:elasticsearch_plugin", False, 9), ("elasticsearch:kibana", False, 5)]
    assert lookup.rank(["cpe:2.3:a:apache:kafka:1:*:*:*:*:*:*:*"], "Apache Kafka")[0]["exact"]


def test_names_are_learned_only_from_the_same_product():
    cves = [cve("CVE-1", "Apache Software Foundation", "Apache Kafka"), cve("CVE-2", "Other", "Kafka UI")]
    assert lookup.learn_names(cves, ["apache:kafka"]) == {"apache software foundation|apache kafka"}


def test_match_eol():
    listed = [{"name": "apache-kafka", "label": "Apache Kafka", "aliases": ["kafka"]}, {"name": "kafka-ui", "label": "UI"}]
    assert lookup.match_eol(listed, ["apache:kafka"]) == "apache-kafka"
    assert lookup.match_eol(listed, ["dpkp:kafka-python"]) is None


def test_windows_only_cves_are_not_hidden_for_looked_up_products():
    from datetime import UTC, datetime

    from app.service import upstream_verdict

    iis = {"cpes": ["microsoft:iis"], "cna_products": [], "origin": "user"}
    vuln = {"published": datetime(2026, 1, 1, tzinfo=UTC), "affected": [], "configurations": [{"operator": "AND", "nodes": [
        {"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:microsoft:iis:7.5:*:*:*:*:*:*:*"}]},
        {"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows_7:-:*:*:*:*:*:*:*"}]}]}]}
    inst = {"version": "7.5", "install_type": "upstream"}
    assert upstream_verdict(iis, vuln, inst, []).status == "unknown"
    assert upstream_verdict(iis | {"origin": "catalog"}, vuln, inst, []).status == "not_affected"


def test_same_named_product_of_another_vendor_is_rejected(monkeypatch):
    class Reply:
        def json(self):
            return {"result": {"identifiers": [{"type": "cpe", "id": "cpe:2.3:a:apache:kafka"}]}}

    monkeypatch.setattr(lookup, "get", lambda http, url: Reply())
    assert lookup._same_vendor(None, "kafka", ["apache:kafka"])
    assert not lookup._same_vendor(None, "unity", ["cisco:unity"])


def test_github_owner_counts_as_the_same_vendor(monkeypatch):
    class Reply:
        def json(self):
            ids = [{"type": "purl", "id": "pkg:npm/next"}, {"type": "purl", "id": "pkg:github/vercel/next.js"}]
            return {"result": {"identifiers": ids}}

    monkeypatch.setattr(lookup, "get", lambda http, url: Reply())
    assert lookup._same_vendor(None, "nextjs", ["vercel:next.js"])
    assert not lookup._same_vendor(None, "nextjs", ["someone:next.js"])


def test_library_products_are_frameworks_shipped_as_packages():
    def p(name, category, *ids):
        return {"name": name, "category": category, "identifiers": [{"type": "purl", "id": i} for i in ids]}

    assert lookup.is_library(p("nextjs", "framework", "pkg:npm/next", "pkg:github/vercel/next.js"))
    assert lookup.is_library(p("django", "framework", "pkg:pypi/django"))
    assert not lookup.is_library(p("nodejs", "framework", "pkg:npm/node"))  # Runtime
    assert not lookup.is_library(p("openssl", "framework", "pkg:github/openssl/openssl"))  # Not distributed as a package
    assert not lookup.is_library(p("tomcat", "server-app", "pkg:maven/org.apache.tomcat/tomcat"))
