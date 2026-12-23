from datetime import date

from app.plan import _action, _compare, _package_targets, _release_targets, choose, cycle_of

TODAY = date(2026, 12, 1)


def release(cycle, latest, eol=False, eol_date=None):
    return {"cycle": cycle, "latest": latest, "is_eol": eol, "eol_date": eol_date}


def candidate(version, high=0, medium=0, eol=False, eol_date=None, kind="newer"):
    return {"kind": kind, "version": version, "is_eol": eol, "eol_date": eol_date, "affected": high + medium, "fixed": 1,
            "by_priority": {"critical": 0, "high": high, "medium": medium, "low": 0}}


def row(cve, status="affected", fixed=None, priority="medium"):
    return {"cve": cve, "status": status, "fixed": fixed, "priority": priority}


def test_cycle_is_longest_match():
    rs = [release("1.3", "1.3.9"), release("1.30", "1.30.9"), release("1", "1.9")]
    assert cycle_of("1.30.4", rs)["cycle"] == "1.30"
    assert cycle_of("v1.31.0", rs)["cycle"] == "1"
    assert cycle_of("2.0", rs) is None


def test_release_targets_skip_older_and_unsupported():
    rs = [release("18", "18.7"), release("17", "17.12"), release("14", "14.24", eol=True), release("13", "13.23", eol=True)]
    targets = _release_targets("13.14", [], rs[3], rs)
    assert [(t["version"], t["kind"]) for t in targets] == [("13.23", "same"), ("17.12", "newer"), ("18.7", "newer")]
    assert _release_targets("18.7", [], rs[0], rs) == []


def test_products_without_releases_use_highest_fix():
    now = [row("a", fixed="9.8p1"), row("b", fixed="10.3"), row("c", "unknown", "11.0")]
    assert [t["version"] for t in _release_targets("9.6p1", now, None, [])] == ["10.3"]


def test_package_targets_separate_ubuntu_pro():
    now = [row("a", fixed="7.0.15-1ubuntu0.24.04.9"), row("b", fixed="7.0.15-1ubuntu0.24.04.10"),
           row("c", fixed="7.0.15-1ubuntu0.24.04.6+esm1")]
    targets = _package_targets({"os": "ubuntu:24.04"}, now, {})
    assert [(t["kind"], t["version"]) for t in targets] == [
        ("package", "7.0.15-1ubuntu0.24.04.10"), ("package_pro", "7.0.15-1ubuntu0.24.04.6+esm1")]


def test_choose_prefers_smallest_safe_and_supported():
    assert choose([candidate("1.1", medium=2), candidate("2.0")], TODAY)["version"] == "1.1"
    assert choose([candidate("1.1", high=1), candidate("2.0")], TODAY)["version"] == "2.0"
    assert choose([candidate("1.1", eol=True), candidate("2.0")], TODAY)["version"] == "2.0"
    soon = date(2027, 1, 1)
    assert choose([candidate("1.1", eol_date=soon), candidate("2.0")], TODAY)["version"] == "2.0"
    assert choose([candidate("1.1", eol_date=soon, kind="same"), candidate("2.0")], TODAY)["version"] == "1.1"
    assert choose([candidate("1.1", high=3), candidate("2.0", high=1)], TODAY)["version"] == "2.0"
    assert choose([candidate("1.1", eol=True)], TODAY)["version"] == "1.1"
    assert choose([], TODAY) is None


def test_unknown_is_not_counted_as_fixed():
    d = _compare([row("a"), row("b"), row("c"), row("u", "unknown")], [row("b", "unknown"), row("c"), row("u"), row("new")])
    assert (d["fixed"], d["affected"], d["unknown"], d["added"]) == (1, 3, 1, 1)


def test_action():
    up, pkg = {"install_type": "upstream", "os": ""}, {"install_type": "distro", "os": ""}
    ok, eol = {"is_eol": False}, {"is_eol": True}
    none, some, unknown = {"affected": 0, "unknown": 0}, {"affected": 1, "unknown": 0}, {"affected": 0, "unknown": 1}
    fixes = candidate("2")
    useless = candidate("2") | {"fixed": 0}
    patch = candidate("1.1", kind="same") | {"fixed": 0}
    assert _action(pkg, some, ok, None) == "set_os"
    assert _action(up, some, ok, fixes) == "update"
    assert _action(up, none, eol, useless) == "update"
    assert _action(up, some, ok, useless) == "no_fix"
    assert _action(up, none, eol, None) == "eol"
    assert _action(up, unknown, ok, None) == "review"
    assert _action(up, none, ok, patch) == "optional"
    assert _action(up, none, ok, useless) == "ok"
    assert _action(up, none, ok, None) == "ok"


def test_choose_skips_candidates_that_fix_nothing():
    useless = candidate("2.8.9", medium=3, kind="same") | {"fixed": 0}
    assert choose([useless, candidate("3.0.1")], TODAY)["version"] == "3.0.1"
    assert choose([useless], TODAY)["version"] == "2.8.9"
