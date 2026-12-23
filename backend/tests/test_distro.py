import re

import pytest

from app.distro import Status, combine, deb_compare, evaluate, known_streams, package_names, package_pattern, rpm_compare
from app.i18n import msg
from app.matching import Verdict
from app.sources.distro import parse_debian, parse_redhat, parse_ubuntu


@pytest.mark.parametrize("low, high", [
    ("1.24.0-2ubuntu7.5", "1.24.0-2ubuntu7.19"), ("3.0.11-1~deb12u1", "3.0.11-1"), ("1.22.1-9+deb12u9", "1.22.1-9+deb12u11"),
    ("9.0", "1:1.0"), ("2.4.52-1ubuntu4", "2.4.52-1ubuntu4.1"), ("1.0~rc1-1", "1.0-1"), ("16.4-0ubuntu0.24.04.1", "16.4-1.pgdg24.04+1")])
def test_deb_order(low, high):
    assert deb_compare(low, high) == -1 and deb_compare(high, low) == 1 and deb_compare(low, low) == 0


@pytest.mark.parametrize("low, high", [
    ("3.0.7-27.el9", "1:3.0.7-27.el9"), ("1:3.0.7-27.el9", "1:3.0.7-28.el9_4"), ("2.4.57-5.el9", "2.4.57-11.el9_4.1"),
    ("1.0~rc1-1", "1.0-1"), ("1.0-1", "1.0^git1-1"), ("1.0^git1-1", "1.0.1-1"), ("8.7p1-38.el9", "8.7p1-38.el9_4.1")])
def test_rpm_order(low, high):
    assert rpm_compare(low, high) == -1 and rpm_compare(high, low) == 1 and rpm_compare(low, low) == 0


def test_package_names():
    assert package_names(["postgresql-{major}", "php{minor}"], "8.3.6-0ubuntu0.24.04.1") == ["postgresql-8", "php8.3"]
    p = re.compile(package_pattern(["php{minor}", "nginx"]))
    assert p.fullmatch("php8.3") and not p.fullmatch("php8.3x") and not p.fullmatch("nginx-mod")


def run(version, os, rows, package="nginx", mode="minor", ships=(), recent=False):
    rows = [Status(o, package, *r) for o, *r in rows]
    known = known_streams([(r.os, r.package, r.fixed_version) for r in rows] + [(os, package, v) for v in ships], mode)
    return evaluate(version, os, [package], mode, rows, known, recent)


def status(*args, **kw):
    return run(*args, **kw)[0].status


def test_backported_fix():
    rows = [("ubuntu:24.04", "fixed", "1.24.0-2ubuntu7.19")]
    v, _ = run("1.24.0-2ubuntu7.5", "ubuntu:24.04", rows)
    assert (v.status, v.fixed_version, v.source) == ("affected", "1.24.0-2ubuntu7.19", "Ubuntu")
    assert status("1.24.0-2ubuntu7.19", "ubuntu:24.04", rows) == "not_affected"


def test_third_party_repository_is_not_cleared():
    # nginx.org 1.30.4 is higher by number but may lack Ubuntu's fix
    rows = [("ubuntu:24.04", "fixed", "1.24.0-2ubuntu7.19")]
    assert status("1.30.4-1~noble", "ubuntu:24.04", rows) == "unknown"
    assert status("1.30.4-1~noble", "ubuntu:24.04", [], ships=["1.24.0-2ubuntu7.19"]) == "unknown"
    # PGDG postgresql-16 isn't in 22.04, so absence from the list proves nothing
    assert status("16.4-1.pgdg22.04+1", "ubuntu:22.04", [], package="postgresql-16") == "unknown"


def test_ubuntu_absence_clears_only_shipped_and_assessed():
    ships = ["3.0.2-0ubuntu1.18"]
    assert status("3.0.2-0ubuntu1", "ubuntu:22.04", [], ships=ships) == "not_affected"
    assert status("3.0.2-0ubuntu1", "ubuntu:22.04", [], ships=ships, recent=True) == "unknown"
    assert status("3.0.2-0ubuntu1", "ubuntu:22.04", []) == "unknown"


def test_absence_is_unknown_for_other_distros():
    for os in ("debian:12", "rhel:9", "almalinux:9"):
        assert status("1.0-1", os, [], ships=["1.0-9"]) == "unknown"


def test_rebase_within_os():
    old = [("rhel:9", "fixed", "8.7p1-38.el9_4.1")]
    assert status("9.9p1-17.el9_9", "rhel:9", old, ships=["9.9p1-20.el9_9"]) == "not_affected"
    assert status("9.9p1-17.el9_9", "rhel:9", old) == "unknown"
    assert status("8.7p1-34.el9", "rhel:9", [("rhel:9", "fixed", "9.9p1-20.el9")], ships=["8.7p1-38.el9"]) == "affected"


def test_combine_trusts_os_unless_fix_is_in_newer_branch():
    no = Verdict("not_affected", "", "NVD")

    def os_says(fixed):
        return Verdict("affected", "", "Red Hat", fixed)

    # CVE-2023-3446: outside NVD's range, but RHEL has fixed it in 3.0.7
    assert combine(no, os_says("1:3.0.7-27.el9"), "1:3.0.7-16.el9_2").status == "affected"
    # CVE-2024-12797: introduced in 3.2; not in 3.0.7
    assert combine(no, os_says("1:3.2.2-6.el9_5.1"), "1:3.0.7-16.el9_2").status == "not_affected"
    assert combine(no, os_says(None), "1:3.0.7-16.el9_2").status == "affected"
    assert combine(no, Verdict("unknown", "", ""), "1:3.0.7-16.el9_2").status == "not_affected"


def test_unfixed_and_minor():
    v, minor = run("1.22.1-9", "debian:12", [("debian:12", "affected", None, None, "", True)])
    assert v.status == "affected" and minor


def test_rhel_modules_match_stream():
    rows = [("rhel:8", "fixed", "1:1.22.1-1.module+el8.8.0+1"), ("rhel:8", "fixed", "1:1.24.0-1.module+el8.10.0+2")]
    assert status("1:1.22.0-1.module+el8.7.0+9", "rhel:8", rows) == "affected"
    assert status("1:1.24.0-1.module+el8.10.0+2", "rhel:8", rows) == "not_affected"
    assert status("1:1.20.1-1.module+el8.7.0+9", "rhel:8", rows) == "unknown"  # No fix for the line
    assert status("1:1.22.1-9.el8", "rhel:8", rows) == "unknown"  # Not a module build
    state = [*rows, ("rhel:8", "not_affected", None, "1.20")]
    assert status("1:1.20.1-1.module+el8.7.0+9", "rhel:8", state) == "not_affected"


def test_rebuild_uses_own_fix_then_rhel():
    rhel = ("rhel:9", "fixed", "1:1.20.1-20.el9")
    assert status("1:1.20.1-16.el9", "almalinux:9", [rhel]) == "affected"
    assert status("1:1.20.1-18.el9.alma.1", "almalinux:9", [("almalinux:9", "fixed", "1:1.20.1-18.el9.alma.1"), rhel]) == "not_affected"
    assert status("1:1.20.1-16.el9", "rocky:9", [("rhel:9", "affected", None, None, "修正を保留")]) == "affected"


def test_conflicting_fixes_are_unknown():
    rows = [("rhel:9", "fixed", "1.0-1"), ("rhel:9", "fixed", "1.0-5")]
    assert [status(v, "rhel:9", rows) for v in ("1.0-0", "1.0-3", "1.0-5")] == ["affected", "unknown", "not_affected"]


WANTED = re.compile("nginx")


def test_parse_ubuntu_prefers_free_fix():
    def a(eco, *events):
        return {"package": {"ecosystem": eco, "name": "nginx"}, "ranges": [{"events": [{"introduced": "0"}, *events]}]}

    rows = parse_ubuntu({"affected": [a("Ubuntu:Pro:24.04:LTS", {"fixed": "2"}), a("Ubuntu:24.04:LTS", {"fixed": "1"}),
                                      a("Ubuntu:22.04:LTS"), a("Ubuntu:Pro:22.04:LTS", {"fixed": "3"}),
                                      a("Ubuntu:Pro:FIPS:24.04:LTS", {"fixed": "9"})]}, "CVE-1", WANTED)
    assert {(r[0], r[4], r[6]) for r in rows} == {("ubuntu:24.04", "1", ""), ("ubuntu:22.04", "3", msg("note.ubuntu_pro"))}


def test_parse_debian():
    def r(**kw):
        return {"nginx": {"CVE-1": {"releases": {"bookworm": kw}}}}

    assert parse_debian(r(status="resolved", fixed_version="0"), WANTED)[0][3] == "not_affected"
    assert parse_debian(r(status="resolved", fixed_version="1.2-1"), WANTED)[0][3:5] == ("fixed", "1.2-1")
    assert parse_debian(r(status="open", urgency="unimportant"), WANTED)[0][7] is True
    assert parse_debian(r(status="undetermined"), WANTED)[0][3] == "unknown"


def test_parse_redhat_module_state():
    def state(product, fix_state, package):
        return {"product_name": f"Red Hat Enterprise Linux {product}", "fix_state": fix_state, "package_name": package}

    data = {"package_state": [state("8", "Will not fix", "nginx:1.20/nginx"), state("9", "Under investigation", "nginx"),
                              state("9.2 Extended Update Support", "Affected", "nginx")]}
    rows = [(r[0], r[3], r[5]) for r in parse_redhat(data, "CVE-1", WANTED)]
    assert rows == [("rhel:8", "affected", "1.20"), ("rhel:9", "unknown", None)]


def test_same_branch_third_party_is_not_cleared():
    php = [("ubuntu:24.04", "fixed", "8.3.6-0ubuntu0.24.04.3")]
    assert status("8.3.10-1+ubuntu24.04.1+deb.sury.org+1", "ubuntu:24.04", php, package="php8.3") == "unknown"
    ha = [("ubuntu:24.04", "fixed", "2.8.5-1ubuntu3.2")]
    assert status("2.8.10-1ppa1~noble", "ubuntu:24.04", ha, package="haproxy") == "unknown"
    # Even without a marker, don't conclude for a newer version not confirmed as OS-shipped
    assert status("2.8.10-1", "ubuntu:24.04", ha, package="haproxy") == "unknown"
    assert status("2.8.10-1", "ubuntu:24.04", [], package="haproxy", ships=["2.8.5-1ubuntu3.2"]) == "unknown"
    # A version shipped by the OS is confirmed via another CVE's fix version
    assert status("2.8.10-1ubuntu1", "ubuntu:24.04", ha, package="haproxy", ships=["2.8.10-1ubuntu1"]) == "not_affected"


def test_base_package_state_is_not_applied_to_module():
    rows = [Status("rhel:9", "php", "not_affected")]
    known = known_streams([("rhel:9", "php", "8.1.30-1.module+el9.5.0+1")], "minor")
    assert evaluate("8.1.32-1.module+el9.6.0+2", "rhel:9", ["php"], "minor", rows, known)[0].status == "unknown"
    module = [Status("rhel:9", "php", "affected", stream="8.1")]
    assert evaluate("8.1.32-1.module+el9.6.0+2", "rhel:9", ["php"], "minor", module, known)[0].status == "affected"
    base = known_streams([("rhel:9", "php", "8.0.30-1.el9")], "minor")
    assert evaluate("8.0.30-1.el9", "rhel:9", ["php"], "minor", module, base)[0].status == "unknown"


def test_higher_epoch_or_unshipped_series_is_not_cleared():
    redis = [("debian:12", "fixed", "5:7.0.15-1~deb12u3")]
    for v in ("6:7.0.15-1rl1~bookworm1", "6:7.0.11-1rl1~bookworm1", "6:7.0.15-1"):
        assert status(v, "debian:12", redis, package="redis") == "unknown", v
    assert status("5:7.0.15-1~deb12u3", "debian:12", redis, package="redis") == "not_affected"
    known = known_streams([("debian:12", "haproxy", "2.6.12-1+deb12u1")], "minor")
    rows = [Status("debian:12", "haproxy", "not_affected")]

    def haproxy(v):
        return evaluate(v, "debian:12", ["haproxy"], "minor", rows, known)[0].status

    assert [haproxy(v) for v in ("3.0.2-1~bpo12+1", "3.0.2-1", "2.6.20-1")] == ["unknown"] * 3
    assert haproxy("2.6.12-1") == "not_affected"


def test_combine_trusts_any_fix_in_own_line():
    from app.matching import OTHER_PRODUCT
    no = Verdict("not_affected", "影響範囲", "NVD")
    many = Verdict("affected", "", "", "9.9p1-7.el9_8", fixes=("8.7p1-49.el9_7", "9.9p1-7.el9_8"))
    assert combine(no, many, "8.7p1-8.el9").status == "affected"
    releases = [{"cycle": "18", "eol_date": None}, {"cycle": "20", "eol_date": None}]
    node = Verdict("affected", "", "", "18.20.4+dfsg-1~deb12u3")
    assert combine(OTHER_PRODUCT, node, "18.13.0+dfsg1-1", releases).status == "affected"
    assert combine(OTHER_PRODUCT, node, "20.1.0-1", releases).status == "not_affected"
    assert combine(no, node, "18.13.0+dfsg1-1", releases).status == "not_affected"


def test_initial_os_version_is_confirmed_by_later_update():
    rows = [("debian:12", "fixed", "2.4.54-1~deb12u1")]
    assert status("2.4.57-2", "debian:12", rows, package="apache2", ships=["2.4.59-1~deb12u1"]) == "not_affected"
    assert status("2.4.70-1", "debian:12", rows, package="apache2", ships=["2.4.59-1~deb12u1"]) == "unknown"


def test_module_build_number_is_ignored_across_distros():
    installed = "2.4.37-41.module_el8.5.0+2576+c8e0c271.alma"

    def judge(fixed, os="rhel:8"):
        known = known_streams([(os, "httpd", fixed)], "minor")
        return evaluate(installed, "almalinux:8", ["httpd"], "minor", [Status(os, "httpd", "fixed", fixed)], known)[0].status

    assert judge("0:2.4.37-41.module+el8.5.0+11772+c8e0c271") == "not_affected"
    assert judge("0:2.4.37-39.module+el8.4.0+12865+a7065a39.1") == "not_affected"
    assert judge("0:2.4.37-41.module+el8.5.0+11772+c8e0c271.1") == "affected"
    assert judge("0:2.4.37-43.module+el8.5.0+13806+b30d9eec.1") == "affected"
    assert judge("2.4.37-41.module_el8.5.0+2600+aaaaaaaa.alma", os="almalinux:8") == "affected"


def test_redis_module_stream_spans_minor_versions():
    fixed = "6.2.7-1.module_el8.7.0+3283+1b5a9d1c"
    known = known_streams([("almalinux:8", "redis", fixed)], "major")
    row = [Status("almalinux:8", "redis", "fixed", fixed)]
    assert evaluate("6.0.9-5.module_el8.4.0+2584+1bb0d2aa", "almalinux:8", ["redis"], "major", row, known)[0].status == "affected"
    assert evaluate("5.0.3-5.module_el8.4.0+2583+b9845322", "almalinux:8", ["redis"], "major", row, known)[0].status == "unknown"
    # Debian 12's Redis is 7.0; don't exclude redis.io 7.2 using OS data
    debian = known_streams([("debian:12", "redis", "5:7.0.15-1~deb12u3")], "major")
    rows = [Status("debian:12", "redis", "fixed", "5:7.0.15-1~deb12u3")]
    assert evaluate("5:7.2.4-1", "debian:12", ["redis"], "major", rows, debian)[0].status == "unknown"


def test_module_fix_is_trusted_when_upstream_is_silent():
    from app.matching import OTHER_PRODUCT
    fix = Verdict("affected", "", "", "6.2.24-3.module_el8.10.0+4413+c276f18d")
    releases = [{"cycle": "6.0", "eol_date": None}, {"cycle": "6.2", "eol_date": None}]
    assert combine(OTHER_PRODUCT, fix, "6.0.9-5.module_el8.4.0+2584+1bb0d2aa", releases).status == "affected"
    assert combine(OTHER_PRODUCT, fix, "6.0.9-5.el8", releases).status == "not_affected"


def test_java_packages():
    rpm = ["java-{major}-openjdk", "java-{minor}.0-openjdk"]
    assert package_names(rpm, "1:1.8.0.392.b08-4.el8")[1] == "java-1.8.0-openjdk"
    assert package_names(rpm, "1:17.0.9.0.9-2.el8")[0] == "java-17-openjdk"
    assert package_names(["openjdk-{major}", "openjdk-lts"], "8u392-ga-1~22.04") == ["openjdk-8", "openjdk-lts"]
    assert re.compile(package_pattern(rpm)).fullmatch("java-1.8.0-openjdk")
    rows = [("rhel:8", "fixed", "1:1.8.0.402.b06-2.el8")]
    assert status("1:1.8.0.392.b08-4.el8", "rhel:8", rows, package="java-1.8.0-openjdk", mode="major") == "affected"
    assert status("1:1.8.0.402.b06-2.el8", "rhel:8", rows, package="java-1.8.0-openjdk", mode="major") == "not_affected"
    rows = [("debian:12", "fixed", "17.0.10+7-1~deb12u1")]
    assert status("17.0.9+9-1~deb12u1", "debian:12", rows, package="openjdk-17", mode="major") == "affected"
    # Ubuntu 22.04's 11 is openjdk-lts; don't judge 21 (another line) by openjdk-lts data
    rows = [("ubuntu:22.04", "fixed", "11.0.22+7-0ubuntu2~22.04.1")]
    assert status("21.0.1+12-1~22.04", "ubuntu:22.04", rows, package="openjdk-lts", mode="major") == "unknown"
