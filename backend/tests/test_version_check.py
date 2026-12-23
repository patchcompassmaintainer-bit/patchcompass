"""Nonexistent versions (e.g. mixed up with another product's) must not become "not affected"."""
from datetime import UTC, datetime

from app.i18n import render
from app.service import DistroData, beyond_known, judge, known_latest

NEXT = {"cpes": ["vercel:next.js"], "cna_products": [], "version_scheme": "", "origin": "user", "deb_packages": [], "rpm_packages": [],
        "stream": None}


def vuln(cve, *ranges, exact=()):
    matches = [{"vulnerable": True, "criteria": "cpe:2.3:a:vercel:next.js:*:*:*:*:*:node.js:*:*",
                "versionStartIncluding": s, "versionEndExcluding": e} for s, e in ranges]
    matches += [{"vulnerable": True, "criteria": f"cpe:2.3:a:vercel:next.js:{v}:*:*:*:*:node.js:*:*"} for v in exact]
    matches += [{"vulnerable": True, "criteria": "cpe:2.3:a:facebook:react:19.0.0:*:*:*:*:*:*:*"}]  # Other products' versions don't count
    return {"cve_id": cve, "cvss_score": 10.0, "configurations": [{"nodes": [{"cpeMatch": matches}]}], "affected": [], "percentile": 0.5,
            "in_kev": False, "via": "nvd", "published": datetime(2025, 12, 3, tzinfo=UTC), "recent": False}


VULNS = [vuln("CVE-2025-55182", ("15.0.0", "15.0.5"), ("16.0.0", "16.0.7"), exact=["14.3.0"]), vuln("CVE-2025-29927", ("15.0.0", "15.2.3"))]


def inst(version, install_type="upstream"):
    return {"version": version, "install_type": install_type, "os": "", "internet_facing": False}


def test_known_latest_comes_from_releases_and_nvd_ranges():
    assert known_latest(NEXT, VULNS, []) == "16.0.7"
    assert known_latest(NEXT, VULNS, [{"cycle": "16", "latest": "16.1.4"}]) == "16.1.4"
    assert known_latest(NEXT, [], []) is None


def test_beyond_known_only_for_a_larger_major_version():
    assert beyond_known(NEXT, "19.0.0", "upstream", "16.0.7")
    assert not beyond_known(NEXT, "16.9.0", "upstream", "16.0.7")  # A new minor version may have just been released
    assert not beyond_known(NEXT, "19.0.0", "distro", "16.0.7")
    assert not beyond_known(NEXT, "19.0.0", "upstream", None)


def test_nonexistent_version_is_undetermined_not_unaffected():
    data = DistroData(NEXT, [], [])
    rows = judge(NEXT, VULNS, data, inst("19.0.0"))
    assert [r["status"] for r in rows] == ["unknown", "unknown"]
    assert "16.0.7" in render(rows[0]["reason"])
    assert [r["cve"] for r in judge(NEXT, VULNS, data, inst("16.0.6"))] == ["CVE-2025-55182"]  # Real versions behave as usual
    assert judge(NEXT, VULNS, data, inst("16.0.7")) == []
