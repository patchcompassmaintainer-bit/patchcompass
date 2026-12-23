"""App libraries: import (sbom) and evaluation of OSV affected ranges (packages)."""

import json
from pathlib import Path

from app import packages, sbom
from app.i18n import render
from app.matching import AFFECTED, NOT_AFFECTED, UNKNOWN

LOCK = {"name": "app", "lockfileVersion": 3, "packages": {
    "": {"name": "app", "dependencies": {"next": "^14.0.0"}, "devDependencies": {"@types/node": "^24"}},
    "node_modules/next": {"version": "14.0.0"},
    "node_modules/@types/node": {"version": "24.0.1", "dev": True},
    "node_modules/postcss": {"version": "8.4.31"},
    "node_modules/next/node_modules/postcss": {"version": "8.4.31"},  # Same versions are merged
    "node_modules/next/node_modules/semver": {"version": "7.0.0"},
    "node_modules/str": {"name": "string-width", "version": "4.2.3"},  # Installed under an alias
    "node_modules/local": {"link": True, "resolved": "packages/local"},
    "packages/local": {"name": "local", "dependencies": {"semver": "^7"}},
}}


def parse(data, filename=""):
    return sbom.parse(json.dumps(data).encode() if not isinstance(data, bytes) else data, filename)


def by_purl(items):
    return {c["purl"]: c for c in items}


def test_npm_lockfile():
    fmt, items, skipped, errors = parse(LOCK)
    assert (fmt, skipped, errors) == ("package-lock.json", 0, [])
    got = {p: c["direct"] for p, c in by_purl(items).items()}
    assert got == {"pkg:npm/next@14.0.0": True, "pkg:npm/%40types/node@24.0.1": True, "pkg:npm/postcss@8.4.31": False,
                   "pkg:npm/semver@7.0.0": False, "pkg:npm/string-width@4.2.3": False}
    assert by_purl(items)["pkg:npm/%40types/node@24.0.1"]["name"] == "@types/node"


def test_repository_lockfile_parses():
    path = Path(__file__).parents[2] / "frontend" / "package-lock.json"
    if path.exists():  # Not in the test image
        _, items, _, errors = sbom.parse(path.read_bytes())
        assert not errors and any(c["name"] == "next" and c["direct"] for c in items)


def test_cyclonedx():
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"bom-ref": "root"}},
           "components": [{"bom-ref": "a", "purl": "pkg:npm/%40babel/core@7.0.0?foo=bar"},
                          {"bom-ref": "b", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                           "components": [{"bom-ref": "c", "purl": "pkg:pypi/Django_Rest@3.0"}]},
                          {"bom-ref": "d", "name": "no-purl"}, {"bom-ref": "e", "purl": "pkg:generic/x@1"}],
           "dependencies": [{"ref": "root", "dependsOn": ["a"]}, {"ref": "a", "dependsOn": ["b"]}]}
    fmt, items, skipped, errors = parse(bom)
    assert (fmt, skipped, errors) == ("CycloneDX", 1, [])
    got = by_purl(items)
    assert got["pkg:npm/%40babel/core@7.0.0"]["direct"] is True
    log4j = got["pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"]
    assert (log4j["ecosystem"], log4j["name"], log4j["direct"]) == ("Maven", "org.apache.logging.log4j:log4j-core", False)
    assert got["pkg:pypi/django-rest@3.0"]["ecosystem"] == "PyPI"
    assert got["pkg:generic/x@1"]["ecosystem"] == ""  # Unmatchable types are kept and shown as "Not matched"
    del bom["dependencies"]
    assert all(c["direct"] is None for c in parse(bom)[1])


def test_spdx():
    doc = {"spdxVersion": "SPDX-2.3", "documentDescribes": ["SPDXRef-root"], "packages": [
        {"SPDXID": "SPDXRef-root", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/app@1.0.0"}]},
        {"SPDXID": "SPDXRef-a", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:golang/github.com/x/y@v1.2.3"}]},
        {"SPDXID": "SPDXRef-b", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:cargo/serde@1.0.0"}]},
        {"SPDXID": "SPDXRef-c"}],
        "relationships": [{"spdxElementId": "SPDXRef-root", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-a"}]}
    fmt, items, skipped, errors = parse(doc)
    assert (fmt, skipped, errors) == ("SPDX", 1, [])
    got = by_purl(items)
    assert got["pkg:golang/github.com/x/y@v1.2.3"]["name"] == "github.com/x/y" and got["pkg:golang/github.com/x/y@v1.2.3"]["direct"]
    assert got["pkg:cargo/serde@1.0.0"]["direct"] is False and "pkg:npm/app@1.0.0" not in got


def test_requirements():
    text = b"# c\nDjango==4.2.0 ; python_version > '3'\nrequests>=2\nzope.interface==5.0 \\\n  --hash=sha256:abc\n-r other.txt\n"
    fmt, items, skipped, errors = sbom.parse(text, "requirements.txt")
    assert (fmt, skipped, errors) == ("requirements.txt", 1, [])
    assert {c["purl"] for c in items} == {"pkg:pypi/django@4.2.0", "pkg:pypi/zope-interface@5.0"}
    crlf = sbom.parse(b"Django==3.2.1 \\\r\n    --hash=sha256:abc\r\nflask==2.0.0\r\n", "requirements.txt")  # pip-compile on Windows
    assert ({c["purl"] for c in crlf[1]}, crlf[2]) == ({"pkg:pypi/django@3.2.1", "pkg:pypi/flask@2.0.0"}, 0)


def test_malformed_input():
    assert parse(b"{broken")[3] == [sbom.MSG["json"]]
    assert parse(b"\xff\xfe")[3] == [sbom.MSG["encoding"]]
    assert parse({"lockfileVersion": 1, "dependencies": {}})[3] == [sbom.MSG["npm_v1"]]
    assert parse({"hello": 1})[3] == [sbom.MSG["format"]]
    assert parse(b"<xml/>", "bom.xml")[3] == [sbom.MSG["format"]]
    assert parse({"lockfileVersion": 3, "packages": {"": {}}})[3] == [sbom.MSG["empty"]]
    assert "文字" in render(parse({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1" * 101}}})[3][0], "ja")
    assert "control characters" in render(parse({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1\x00"}}})[3][0], "en")
    many = {"lockfileVersion": 3, "packages": {f"node_modules/p{i}": {"version": "1.0.0"} for i in range(sbom.MAX_COMPONENTS + 1)}}
    assert parse(many)[3][0] == sbom.MSG["too_many"]
    assert sbom.parse_purl("pkg:npm/next") is None and sbom.parse_purl("not a purl") is None


def rec(*ranges, versions=(), ecosystem="npm", name="next"):
    return {"id": "GHSA-x", "affected": [{"package": {"ecosystem": ecosystem, "name": name}, "ranges": list(ranges),
                                          "versions": list(versions)}]}


def rng(*events, type_="SEMVER"):
    return {"type": type_, "events": [dict([e]) for e in events]}


def test_semver_order():
    k = packages.semver_key
    assert k("1.0.0-alpha") < k("1.0.0-alpha.1") < k("1.0.0-beta") < k("1.0.0-beta.2") < k("1.0.0-beta.11") < k("1.0.0-rc.1") < k("1.0.0")
    assert k("v1.2.3") == k("1.2.3+build") and k("13.0") == k("13.0.0") and k("01.2.3") is None and k("1.2.3.4") is None
    n = packages.numeric_key
    assert n("2.9") < n("2.10") and n("2.15") == n("2.15.0") and n("2.0-beta9") is None and n("5.3.Final") is None


def test_semver_range():
    r = rec(rng(("introduced", "13.4.0"), ("fixed", "14.1.1")))
    assert packages.evaluate(r, "npm", "next", "14.0.0") == packages.Result(AFFECTED, packages.MSG["in_range"], "14.1.1")
    assert packages.evaluate(r, "npm", "next", "14.1.1").status == NOT_AFFECTED
    assert packages.evaluate(r, "npm", "next", "13.3.9").status == NOT_AFFECTED
    assert packages.evaluate(r, "npm", "next", "14.1.1-canary.1").status == AFFECTED  # Prereleases precede the release
    assert packages.evaluate(r, "npm", "other", "14.0.0").status == UNKNOWN  # The record lacks this package


def test_multiple_ranges_and_last_affected():
    r = rec(rng(("introduced", "0"), ("fixed", "13.5.7"), ("introduced", "14.0.0"), ("fixed", "14.2.10")),
            rng(("introduced", "15.0.0"), ("last_affected", "15.0.2")))
    assert packages.evaluate(r, "npm", "next", "12.0.0").fixed_version == "13.5.7"
    assert packages.evaluate(r, "npm", "next", "13.5.7").status == NOT_AFFECTED
    assert packages.evaluate(r, "npm", "next", "14.1.0").fixed_version == "14.2.10"
    hit = packages.evaluate(r, "npm", "next", "15.0.2")
    assert hit.status == AFFECTED and hit.fixed_version is None  # No fixed version given
    assert packages.evaluate(r, "npm", "next", "15.0.3").status == NOT_AFFECTED


def test_ecosystem_ranges():
    py = rec(rng(("introduced", "0"), ("fixed", "4.2.1"), type_="ECOSYSTEM"), ecosystem="PyPI", name="Django")
    assert packages.evaluate(py, "PyPI", "django", "4.2rc1").fixed_version == "4.2.1"
    assert packages.evaluate(py, "PyPI", "django", "4.2.1").status == NOT_AFFECTED
    mvn = rec(rng(("introduced", "2.0"), ("fixed", "2.15.0"), type_="ECOSYSTEM"), versions=["2.14.1"], ecosystem="Maven", name="g:a")
    assert packages.evaluate(mvn, "Maven", "g:a", "2.14.1").status == AFFECTED  # Version in the list
    assert packages.evaluate(mvn, "Maven", "g:a", "2.14.2").fixed_version == "2.15.0"  # Numeric-only versions are compared
    assert packages.evaluate(mvn, "Maven", "g:a", "2.15.0").status == NOT_AFFECTED
    assert packages.evaluate(mvn, "Maven", "g:a", "2.14.2-RC1").status == UNKNOWN  # Versions with qualifiers are not compared
    git = rec({"type": "GIT", "events": [{"introduced": "abc"}]})
    assert packages.evaluate(git, "npm", "next", "1.0.0").status == UNKNOWN
    bad = rec(rng(("introduced", "0"), ("fixed", "not-a-version")))
    assert packages.evaluate(bad, "npm", "next", "1.0.0").status == UNKNOWN


def test_judge_trusts_osv_but_flags_conflicts():
    mvn = rec(rng(("introduced", "2.0"), ("fixed", "2.15.0"), type_="ECOSYSTEM"), ecosystem="Maven", name="g:a")
    got = packages.judge(mvn, "Maven", "g:a", "2.14.2.Final")
    assert (got.status, got.reason, got.fixed_version) == (AFFECTED, packages.MSG["osv_only"], "2.15.0")
    r = rec(rng(("introduced", "1.0.0"), ("fixed", "1.2.0")))
    assert packages.judge(r, "npm", "next", "1.3.0").status == UNKNOWN  # OSV and range entries disagree


def test_recommend_smallest_version_fixing_all():
    a = rec(rng(("introduced", "0"), ("fixed", "14.1.1")))
    b = rec(rng(("introduced", "14.0.0"), ("fixed", "14.2.10"), ("introduced", "15.0.0-canary.1"), ("fixed", "15.0.0-rc.1")))
    c = rec(rng(("introduced", "14.2.10"), ("fixed", "14.2.15")))  # Newly introduced in 14.2.10
    checked = {"14.2.10": set(), "14.2.15": set()}
    assert packages.recommend("npm", "next", "14.0.0", [a, b], checked) == ("14.2.10", "")
    assert packages.recommend("npm", "next", "14.0.0", [a, b], {}) == ("14.2.10", packages.MSG["unverified"])  # Checked by the worker
    assert packages.recommend("npm", "next", "14.0.0", [a, b, c], checked) == ("14.2.15", "")
    assert packages.recommend("npm", "next", "14.0.0", [a, b], {"14.2.10": {"GHSA-y"}}) == (None, packages.MSG["no_fix"])
    assert packages.recommend("npm", "next", "15.0.0-canary.2", [b], {"15.0.0-rc.1": set()}) == ("15.0.0-rc.1", "")
    assert packages.recommend("Hex", "x", "1.0", [a], {}) == (None, packages.MSG["no_compare"])
    go = {"affected": [{"package": {"ecosystem": "Go", "name": "x"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.4"}]}]}]}
    assert packages.recommend("Go", "x", "v1.2.3", [go], {"v1.2.4": set()}) == ("v1.2.4", "")
    # Even if a Maven range has an incomparable version (2.0-beta9), recommend versions confirmed by the list and OSV query results
    log4j = rec(rng(("introduced", "2.0-beta9"), ("fixed", "2.15.0"), type_="ECOSYSTEM"), versions=["2.14.1"],
                ecosystem="Maven", name="g:a")
    assert packages.recommend("Maven", "g:a", "2.14.1", [log4j], {"2.15.0": set()}) == ("2.15.0", "")
    assert packages.judge(log4j, "Maven", "g:a", "2.14.1") == packages.Result(AFFECTED, packages.MSG["listed"], "2.15.0")


def test_aliases_are_merged():
    from app.apps import same_vulns

    recs = [{"id": "GHSA-1", "aliases": ["CVE-1"]}, {"id": "PYSEC-1", "aliases": ["CVE-1"]}, {"id": "GHSA-2", "aliases": []},
            {"id": "GO-1", "aliases": ["GHSA-2"]}, {"id": "GHSA-3", "aliases": ["CVE-3"]}]
    assert sorted(sorted(r["id"] for r in g) for g in same_vulns(recs)) == [["GHSA-1", "PYSEC-1"], ["GHSA-2", "GO-1"], ["GHSA-3"]]


def test_cvss3_score():
    assert packages.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
    assert packages.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert packages.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N") == 5.4
    assert packages.cvss3_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert packages.cvss3_score("CVSS:4.0/AV:N") is None and packages.cvss3_score("CVSS:3.1/AV:X") is None
