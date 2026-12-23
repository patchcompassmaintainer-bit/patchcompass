import pytest

from app.i18n import render
from app.matching import evaluate, prioritize

CPES = ["f5:nginx", "openbsd:openssh"]
NAMES = ["NGINX Open Source", "redis|redis"]


def cpe(criteria="cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", vulnerable=True, **bounds):
    return {"criteria": criteria, "vulnerable": vulnerable, **bounds}


def nvd(*matches, operator=None, platform=None):
    nodes = [{"cpeMatch": list(matches)}]
    if platform:
        nodes.append({"cpeMatch": [cpe(platform, vulnerable=False)]})
    return [{"nodes": nodes, **({"operator": operator} if operator else {})}]


def cna(*versions, product="NGINX Open Source", vendor="F5", default="unaffected", **extra):
    return [{"affectedData": [{"vendor": vendor, "product": product, "defaultStatus": default,
                               "versions": list(versions), **extra}]}]


def run(version, configurations=(), affected=(), install_type="upstream"):
    return evaluate(version, install_type, CPES, NAMES, list(configurations), list(affected))


RANGE = {"versionStartIncluding": "1.25.0", "versionEndExcluding": "1.26.3"}


@pytest.mark.parametrize("version, status", [
    ("1.24.9", "not_affected"), ("1.25.0", "affected"), ("1.26.2", "affected"), ("1.26.3", "not_affected")])
def test_nvd_range_boundaries(version, status):
    assert run(version, nvd(cpe(**RANGE))).status == status


def test_nvd_reports_fixed_version():
    assert run("1.26.2", nvd(cpe(**RANGE))).fixed_version == "1.26.3"


def test_nvd_wins_over_cna():
    v = run("1.26.3", nvd(cpe(**RANGE)), cna({"version": "0", "lessThan": "9", "status": "affected"}))
    assert (v.status, v.source) == ("not_affected", "NVD")


def test_other_products_cpe_falls_back_to_cna():
    other = nvd(cpe("cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*", versionEndExcluding="99"))
    v = run("1.30.1", other, cna({"version": "1.30.0", "lessThan": "1.30.9", "status": "affected"}))
    assert (v.status, v.source, v.fixed_version) == ("affected", "CNA", "1.30.9")


def test_no_data_is_unknown_not_safe():
    assert run("1.30.1").status == "unknown"
    assert run("1.30.1", nvd(cpe())).status == "unknown"


def test_windows_only_is_excluded_for_linux():
    conf = nvd(cpe(**RANGE), operator="AND", platform="cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*")
    assert run("1.26.0", conf).status == "not_affected"


def test_specific_platform_is_unknown():
    conf = nvd(cpe(**RANGE), operator="AND", platform="cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*")
    assert run("1.26.0", conf).status == "unknown"


def test_openssh_patch_level_matches_any_update():
    conf = nvd(cpe("cpe:2.3:a:openbsd:openssh:9.3:*:*:*:*:*:*:*"))
    assert run("9.3p1", conf).status == "affected"
    conf = nvd(cpe("cpe:2.3:a:openbsd:openssh:9.3:p2:*:*:*:*:*:*"))
    assert run("9.3p1", conf).status == "not_affected"


def test_distro_package_is_never_asserted_as_affected():
    v = run("1.26.2-1ubuntu1", nvd(cpe(**RANGE)), install_type="distro")
    assert v.status == "unknown" and "移植" in render(v.reason, "ja") and "backported" in render(v.reason, "en")
    assert run("1.26.3-1", nvd(cpe(**RANGE)), install_type="distro").status == "not_affected"


def test_cna_expression_syntax():
    a = cna({"version": ">= 1.2.0, < 1.2.5", "status": "affected"})
    assert run("1.2.4", affected=a).status == "affected"
    assert run("1.2.5", affected=a).status == "not_affected"


@pytest.mark.parametrize("version, status", [
    ("1.26.2", "affected"), ("1.26.3", "not_affected"), ("1.27.1", "affected"), ("1.27.4", "not_affected"),
    ("1.28.0", "not_affected"), ("1.20.0", "affected")])
def test_cna_changes_per_branch(version, status):
    a = cna({"version": "1.11.4", "lessThan": "*", "status": "affected", "changes": [
        {"at": "1.27.4", "status": "unaffected"}, {"at": "1.26.3", "status": "unaffected"}]}, default="unknown")
    assert run(version, affected=a).status == status


def test_cna_default_unknown():
    a = cna({"version": "1.31.0", "lessThan": "1.31.11", "status": "affected"},
            {"version": "1.30.0", "lessThan": "1.30.9", "status": "affected"}, default="unknown")
    assert run("1.30.9", affected=a).status == "not_affected"
    assert run("1.28.0", affected=a).status == "unknown"  # Old cycle the vendor hasn't evaluated


def test_cna_vendor_qualified_name():
    v = {"version": "0", "lessThan": "8", "status": "affected"}
    assert run("7.0", affected=cna(v, product="Redis", vendor="Redis")).status == "affected"
    assert run("7.0", affected=cna(v, product="Redis", vendor="Other")).status == "unknown"


def test_unreadable_versions_are_unknown():
    assert run("1.0", affected=cna({"version": "R32 P2", "status": "affected"})).status == "unknown"
    assert run("my-build", nvd(cpe(**RANGE))).status == "unknown"


def test_priority():
    assert prioritize("affected", 4.0, 0.1, True, False) == "critical"
    assert prioritize("affected", 9.8, None, False, True) == "high"
    assert prioritize("affected", 9.8, None, False, False) == "medium"
    assert prioritize("affected", 5.0, 0.99, False, True) == "high"
    assert prioritize("affected", None, None, False, False) == "medium"
    assert prioritize("affected", 5.0, 0.1, False, True) == "low"


def test_branch_fix_beats_catch_all_range():
    # Real data from CVE-2026-137663
    a = cna({"version": "1.31.0", "lessThan": "1.31.11", "status": "affected"},
            {"version": "1.30.0", "lessThan": "1.30.9", "status": "affected"},
            {"version": "0.8.21", "lessThan": "*", "status": "affected"}, default="unknown")
    assert run("1.30.9", affected=a).status == "not_affected"
    assert run("1.30.8", affected=a).status == "affected"
    assert run("1.28.0", affected=a).status == "affected"


def test_reintroduced_in_same_branch_is_affected():
    a = cna({"version": "1.30.0", "lessThan": "1.30.3", "status": "affected"},
            {"version": "1.30.5", "lessThan": "1.30.7", "status": "affected"})
    assert run("1.30.6", affected=a).status == "affected"


def test_product_as_platform_only_is_not_affected():
    jenkins = cpe("cpe:2.3:a:jenkins:jenkins:*:*:*:*:*:*:*:*", versionEndExcluding="1.586")
    conf = [{"operator": "AND", "nodes": [{"cpeMatch": [jenkins]}, {"cpeMatch": [cpe(vulnerable=False)]}]}]
    assert run("1.26.0", conf).status == "not_affected"


def test_other_version_scheme_is_ignored_when_own_range_exists():
    plus = cpe(versionStartIncluding="r22", versionEndIncluding="r27")
    assert run("1.30.9", nvd(plus, cpe(**RANGE))).status == "not_affected"
    assert run("1.30.9", nvd(plus)).status == "unknown"


def test_conflict_between_nvd_and_cna():
    narrow = nvd(cpe(versionStartIncluding="1.30.0", versionEndExcluding="1.30.1"))
    same_branch = cna({"version": "1.30.0", "lessThan": "1.30.9", "status": "affected"})
    v = run("1.30.4", narrow, same_branch)
    assert v.status == "unknown" and "食い違い" in render(v.reason, "ja")
    broad = cna({"version": "0", "lessThan": "1.31.0", "status": "affected"})
    assert run("1.30.4", narrow, broad).status == "not_affected"


def test_version_parsing_is_linear():
    import time

    from app.versions import parse
    start = time.monotonic()
    assert parse("1.27.0-0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b (dirty)") is None
    assert parse("1" + "a" * 60 + "!") is None
    assert time.monotonic() - start < 0.5


def test_vendor_suffix_does_not_escape_inclusive_bound():
    r = cna({"version": "8.0.0", "lessThanOrEqual": "8.0.36", "status": "affected"})
    for v in ("8.0.36", "8.0.36-1.el9", "8.0.36-commercial", "8.0.36-1ubuntu22.04", "1:8.0.36+maria~ubu2204"):
        assert run(v, affected=r).status == "affected", v
    assert run("8.0.37-1.el9", affected=r).status == "not_affected"
    from app.versions import clean_upstream
    for v in ("9.0.0-M1", "3.0.0-beta2", "1.1.1k", "9.8p1", "1.31.0-rc1"):
        assert clean_upstream(v) == v
    assert clean_upstream("10.11.6-MariaDB-log") == "10.11.6"


def test_pinned_upper_bound_covers_release_line():
    # CVE-2026-58040 (Node.js)
    r = cna(*({"version": v, "lessThanOrEqual": v, "status": "affected"} for v in ("22.23.1", "24.18.0", "26.5.0")))
    assert [run(v, affected=r).status for v in ("22.10.0", "22.23.1", "24.5.0")] == ["affected"] * 3
    assert [run(v, affected=r).status for v in ("22.23.2", "24.18.1", "20.0.0", "27.0.0")] == ["not_affected"] * 4


def test_wildcard_bound():
    r = cna({"version": "4.0", "lessThan": "4.*", "status": "affected"}, {"version": "22.0", "lessThan": "22.4.1", "status": "affected"})
    assert run("24.5.0", affected=r).status == "not_affected"
    hit = run("4.9.1", affected=r)
    assert (hit.status, hit.fixed_version) == ("affected", None)
    assert run("22.4.0", affected=r).fixed_version == "22.4.1"


def test_portable_openssh_on_inclusive_bound_is_unknown():
    r = cna({"version": "6.9", "lessThanOrEqual": "9.8", "status": "affected"})
    assert [run(v, affected=r).status for v in ("9.7p1", "9.8p1", "9.9p1")] == ["affected", "unknown", "not_affected"]


def test_eol_line_is_not_cleared_by_silence():
    from datetime import UTC, date, datetime

    from app.service import upstream_verdict
    releases = [{"cycle": "1.30", "eol_date": date(2025, 11, 13)}, {"cycle": "1.31", "eol_date": None}]

    def verdict(version, *versions, day=1, month=2):
        vuln = {"configurations": [], "affected": cna(*versions), "published": datetime(2026, month, day, tzinfo=UTC)}
        inst = {"version": version, "install_type": "upstream"}
        return upstream_verdict({"cpes": CPES, "cna_products": NAMES}, vuln, inst, releases).status

    newer = {"version": "1.31.0", "lessThan": "1.31.5", "status": "affected"}
    own = {"version": "1.30.0", "lessThan": "1.30.4", "status": "affected"}
    assert verdict("1.30.9", newer) == "unknown"           # Published after EOL; doesn't mention its own cycle
    assert verdict("1.30.9", newer, own) == "not_affected"  # Its own cycle is evaluated
    assert verdict("1.31.6", newer) == "not_affected"       # Supported
    assert verdict("1.30.9", {"version": "1.0.0", "lessThan": "1.20.0", "status": "affected"}) == "not_affected"
    releases[0]["eol_date"] = date(2026, 6, 1)
    assert verdict("1.30.9", newer) == "not_affected"       # Supported at publication


def test_whole_line_named_by_vendor_conflicts_with_nvd():
    # CVE-2025-59465: NVD marks only 20 and later affected; the vendor marks all of the 18 line
    r = cna({"version": "18.0", "lessThan": "18.*", "status": "affected"}, {"version": "20.0", "lessThan": "20.20.0", "status": "affected"})
    conf = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:{CPES[0]}:*:*:*:*:*:*:*:*",
                                      "versionStartIncluding": "20.0.0", "versionEndExcluding": "20.20.0"}]}]}]
    assert run("18.20.4", conf, r).status == "unknown"
    assert run("20.20.1", conf, r).status == "not_affected"


def test_unlisted_old_line_and_exclusive_end():
    from datetime import UTC, date, datetime

    from app.service import upstream_verdict
    releases = [{"cycle": "14", "eol_date": date(2027, 1, 1), "is_eol": False},
                {"cycle": "13", "eol_date": date(2025, 11, 13), "is_eol": True}]

    def verdict(version, *versions):
        vuln = {"configurations": [], "affected": cna(*versions), "published": datetime(2026, 2, 1, tzinfo=UTC)}
        inst = {"version": version, "install_type": "upstream"}
        return upstream_verdict({"cpes": CPES, "cna_products": NAMES}, vuln, inst, releases).status

    v14 = {"version": "14.0", "lessThan": "14.20", "status": "affected"}
    v12 = {"version": "12.0", "lessThan": "13.0", "status": "affected"}
    assert verdict("11.5", v14) == "unknown"       # Cycle too old to be in the list
    assert verdict("15.0", v14) == "not_affected"  # New cycle not yet in the list
    assert verdict("13.23", v12, v14) == "unknown"
    assert verdict("14.20", v12, v14) == "not_affected"
    text = [{"version": v, "status": "affected"} for v in (">= 12.0, < 13.0", ">= 14.0, < 14.20")]
    assert verdict("13.23", *text) == "unknown"


def test_vendor_range_beats_exact_versions_in_nvd():
    # CVE-2026-48615: NVD lists only single points like 22.22.3; the vendor means "22.22.3 or lower in that cycle"
    r = cna(*({"version": v, "lessThanOrEqual": v, "status": "affected"} for v in ("22.22.3", "24.16.0")))
    conf = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:{CPES[0]}:{v}:*:*:*:*:*:*:*"}
                                      for v in ("22.22.3", "24.16.0")]}]}]
    assert [run(v, conf, r).status for v in ("22.12.0", "22.22.3", "24.5.0")] == ["affected"] * 3
    assert [run(v, conf, r).status for v in ("22.22.4", "20.0.0")] == ["not_affected"] * 2


def test_vendor_range_starting_in_own_line_conflicts_with_nvd():
    # CVE-2024-31228 shape: NVD marks affected from the 7.2 line, the vendor from 7.0.0
    r = cna({"version": ">= 1.30.0, < 1.32.6", "status": "affected"})
    narrow = nvd(cpe(versionStartIncluding="1.32.0", versionEndExcluding="1.32.6"))
    assert run("1.30.9", narrow, r).status == "unknown"
    assert run("1.32.6", narrow, r).status == "not_affected"


def test_coarse_vendor_range_does_not_override_own_line_fix():
    coarse = {"version": ">= 1.30.0, < 1.32.6", "status": "affected"}
    own = {"version": ">= 1.30.0, < 1.30.9", "status": "affected"}
    for both in (cna(coarse, own), cna(own, coarse)):
        assert run("1.30.9", affected=both).status == "not_affected"
        assert run("1.30.8", affected=both).status == "affected"
    # If NVD lists a fixed version for its own cycle, prefer it over the vendor's rough range
    ranges = nvd(cpe(versionStartIncluding="1.30.0", versionEndExcluding="1.30.9"),
                 cpe(versionStartIncluding="1.32.0", versionEndExcluding="1.32.6"))
    for vendor in (cna(coarse), cna({"version": "1.30.0", "lessThan": "1.32.6", "status": "affected"})):
        assert run("1.30.9", ranges, vendor).status == "not_affected"
        assert run("1.30.8", ranges, vendor).status == "affected"


# ---- Java ----
JAVA = ["oracle:jdk", "oracle:jre", "oracle:openjdk", "oracle:java_se"]
JAVA_NAMES = ["Oracle Java SE", "Java SE JDK and JRE"]


def jrun(version, configurations=(), affected=(), install_type="upstream", scheme="openjdk"):
    return evaluate(version, install_type, JAVA, JAVA_NAMES, list(configurations), list(affected), scheme)


def jdk(version, update="*", product="jdk"):
    return cpe(f"cpe:2.3:a:oracle:{product}:{version}:{update}:*:*:*:*:*:*")


# CVE-2024-20918 shape: Oracle lists only the last affected version per cycle (8u391 means 8u391 and earlier)
CPU_2024_01 = nvd(jdk("1.8.0", "update391"), jdk("11.0.21"), jdk("17.0.9"), jdk("21.0.1"), jdk("1.8.0", "update391", "jre"))


@pytest.mark.parametrize("version, status", [
    ("8u392", "affected"), ("1.8.0_392", "affected"), ("1.8.0.392", "affected"), ("8u391", "affected"), ("8u202", "affected"),
    ("8u402", "not_affected"), ("8u401", "not_affected"), ("1.8.0_402", "not_affected"),
    ("17.0.9", "affected"), ("17.0.9+9", "affected"), ("jdk-17.0.9", "affected"), ("17.0.1", "affected"),
    ("17.0.10", "not_affected"), ("21.0.1+12-LTS", "affected"), ("21.0.2+13-LTS", "not_affected"),
    ("11.0.21", "affected"), ("11.0.22", "not_affected"), ("22.0.1", "not_affected"),
    ("17.0.9.1", "unknown"), ("11.0.21.1", "unknown"), ("17.0.9.1+1", "unknown"),  # Out-of-band fixes lack the scheduled fixes
    ("17.0.10.1", "not_affected"),
])
def test_java_last_affected_version_means_and_prior(version, status):
    assert jrun(version, CPU_2024_01).status == status


def test_java_distro_versions():
    assert jrun("1:1.8.0.392.b08-4.el8", CPU_2024_01, install_type="distro").status == "unknown"  # Within upstream range; OS data decides
    assert jrun("1:1.8.0.402.b06-1.el8", CPU_2024_01, install_type="distro").status == "not_affected"
    assert jrun("17.0.10+7-1~deb12u1", CPU_2024_01, install_type="distro").status == "not_affected"
    assert jrun("1:17.0.9.0.9-2.el8", CPU_2024_01, install_type="distro").status == "unknown"


def test_java_nvd_forms():
    # Old CVEs write update_33, update10_b31, 8:update282, 7u321, etc.
    assert jrun("8u33", nvd(jdk("1.8.0", "update_33"))).status == "affected"
    assert jrun("8u40", nvd(jdk("1.8.0", "update_33"))).status == "not_affected"
    assert jrun("8u282", nvd(jdk("8", "update282", "openjdk"))).status == "affected"
    assert jrun("7u321", nvd(cpe("cpe:2.3:a:oracle:jdk:7u321:*:*:*:*:*:*:*"))).status == "affected"
    # OpenJDK contemporary with Oracle 8u511 is 8u512. Oracle's data can't tell whether 8u514 has the same fix
    assert [jrun(v, nvd(jdk("1.8.0", "update511_b32"))).status for v in ("8u512", "8u514", "8u521")] == \
        ["affected", "unknown", "not_affected"]
    assert jrun("8u392", nvd(jdk("1.8.0", "*", "openjdk"))).status == "not_affected"  # 1.8.0:* in old CVEs is the initial release of 8
    assert [jrun(v, nvd(jdk("1.8.0", "-", "openjdk"))).status for v in ("8", "8u5", "8u11")] == ["affected", "unknown", "not_affected"]
    typo = nvd(cpe("cpe:2.3:a:oracle:java_se:17.1:*:*:*:*:*:*:*"))  # Typo in CVE-2019-10219
    assert [jrun(v, typo).status for v in ("17.0.21", "21.0.1")] == ["unknown", "not_affected"]
    assert jrun("6u25", nvd(cpe("cpe:2.3:a:oracle:jdk:*:update19:*:*:*:*:*:*", versionEndIncluding="1.6.0"))).status == "not_affected"
    assert jrun("6u19", nvd(cpe("cpe:2.3:a:oracle:jdk:*:update19:*:*:*:*:*:*", versionEndIncluding="1.6.0"))).status == "affected"
    ranges = nvd(cpe("cpe:2.3:a:oracle:openjdk:*:*:*:*:*:*:*:*", versionStartIncluding="11", versionEndIncluding="11.0.18"),
                 cpe("cpe:2.3:a:oracle:openjdk:*:*:*:*:*:*:*:*", versionEndExcluding="8"))
    assert [jrun(v, ranges).status for v in ("11.0.18", "11.0.19", "1.7.0_80", "8u362")] == \
        ["affected", "not_affected", "affected", "not_affected"]


def test_java_cna_listing():
    # CNA-only CVE. Versions come with product names (incl. GraalVM) or as bare versions
    old = cna(*({"version": v, "status": "affected"} for v in ("Oracle Java SE:8u391", "Oracle Java SE:17.0.9",
                                                                 "Oracle GraalVM Enterprise Edition:21.3.8")),
              product="Java SE JDK and JRE", vendor="Oracle Corporation", default=None)
    new = cna(*({"version": v, "status": "affected"} for v in ("8u441", "8u441-perf", "21.0.6")), product="Oracle Java SE")
    assert [jrun(v, affected=old).status for v in ("8u392", "8u402", "17.0.9", "21.0.1")] == \
        ["affected", "not_affected", "affected", "not_affected"]
    assert [jrun(v, affected=new).status for v in ("8u442", "8u452", "21.0.6", "21.0.7")] == \
        ["affected", "not_affected", "affected", "not_affected"]
    assert render(jrun("8u392", affected=old).reason, "ja") == "影響範囲 8u391 以前 (同時期の 8u392 を含む)"


def test_java_eol_line_unlisted_is_unknown():
    from datetime import UTC, date, datetime

    from app.service import upstream_verdict
    releases = [{"cycle": "21", "eol_date": None, "is_eol": False}, {"cycle": "20", "eol_date": date(2023, 9, 19), "is_eol": True}]
    product = {"cpes": JAVA, "cna_products": JAVA_NAMES, "version_scheme": "java"}

    def verdict(version, published):
        vuln = {"configurations": CPU_2024_01, "affected": [], "published": datetime(*published, tzinfo=UTC)}
        return upstream_verdict(product, vuln, {"version": version, "install_type": "upstream"}, releases).status

    assert verdict("20.0.2", (2024, 1, 16)) == "unknown"  # After EOL of the 20 line, and Oracle doesn't list 20
    assert verdict("21.0.2", (2024, 1, 16)) == "not_affected"


def test_java_performance_pack_is_another_product():
    # CVE-2025-21502 shape: in the 8 line only 8u431-perf is affected
    perf = nvd(jdk("1.8.0", "update431"), jdk("17.0.13"))
    perf[0]["nodes"][0]["cpeMatch"][0]["criteria"] = "cpe:2.3:a:oracle:jdk:1.8.0:update431:*:*:enterprise_performance_pack:*:*:*"
    only = cna({"version": "8u431-perf", "status": "affected"}, {"version": "17.0.13", "status": "affected"}, product="Oracle Java SE")
    for kw in ({"configurations": perf}, {"affected": only}):
        # Oracle's regular builds are not affected. OpenJDK 8 may or may not include the same fix
        assert [jrun(v, scheme="java", **kw).status for v in ("8u391", "17.0.13")] == ["not_affected", "affected"]
        assert [jrun(v, **kw).status for v in ("8u392", "8u441", "17.0.13")] == ["unknown", "not_affected", "affected"]
