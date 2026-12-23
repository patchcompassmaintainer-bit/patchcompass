import pytest

from app.versions import compare, java, parse, target, upstream_part


@pytest.mark.parametrize("low, high", [
    ("1.9.0", "1.10.0"), ("1.1.1k", "1.1.1l"), ("1.0.2z", "1.0.2zg"), ("1.1.1", "1.1.1a"),
    ("9.0.0.M1", "9.0.0"), ("11.0.0-M20", "11.0.0"), ("9.3p1", "9.3p2"), ("9.3p2", "9.4"),
    ("3.13.0b1", "3.13.0rc1"), ("3.13.0rc1", "3.13.0"), ("17beta2", "17.0"), ("16.4", "16.10"),
])
def test_order(low, high):
    assert compare(low, high) == -1
    assert compare(high, low) == 1


def test_equal_ignores_trailing_zero_and_v():
    assert compare("v1.30", "1.30.0") == 0


@pytest.mark.parametrize("bad", ["", "n/a", "R32 P2", "unspecified", "93dc0e50739c225f5aee2e803800a47fc0feb906", None])
def test_unparseable_is_none(bad):
    assert parse(bad) is None
    assert compare("1.0", bad) is None


def test_upstream_part():
    assert upstream_part("1:1.24.0-2ubuntu7.5") == "1.24.0"
    assert upstream_part("2.4.37-65.module+el8.10.0") == "2.4.37"
    assert upstream_part("15.8+dfsg-1~deb12u1") == "15.8"


@pytest.mark.parametrize("raw, expected", [
    ("8u392", "8.0.392"), ("1.8.0_392", "8.0.392"), ("1.8.0.392", "8.0.392"), ("1.8.0.392.b08", "8.0.392"),
    ("jdk8u392-b08", "8.0.392"), ("8u511b33-perf", "8.0.511"), ("1.7.0_80", "7.0.80"), ("1.8.0", "8.0"), ("8.0.392", "8.0.392"),
    ("17.0.9", "17.0.9"), ("17.0.9+9", "17.0.9"), ("21.0.1+12-LTS", "21.0.1"), ("jdk-17.0.9", "17.0.9"),
    ("17.0.9.0.9", "17.0.9.0"), ("11.0.32.1", "11.0.32.1"), ("22-ea+5", "22-ea"), ("1.4.2_42", "1.4.2_42"), ("0", "0"),
])
def test_java_forms(raw, expected):
    assert java(raw) == expected


@pytest.mark.parametrize("raw, install_type, expected", [
    ("8u392", "upstream", "8.0.392"), ("jdk-17.0.9", "upstream", "17.0.9"),
    ("17.0.9+9-1~deb12u1", "distro", "17.0.9"), ("8u392-ga-1~22.04", "distro", "8.0.392"),
    ("11.0.21+9-0ubuntu1~22.04", "distro", "11.0.21"), ("1:1.8.0.392.b08-4.el8", "distro", "8.0.392"),
    ("1:17.0.9.0.9-2.el8", "distro", "17.0.9.0"),
])
def test_java_target(raw, install_type, expected):
    assert target(raw, install_type, "java") == expected


def test_java_order_and_others_unchanged():
    assert compare(java("1.8.0_392"), java("8u402")) == -1 and compare(java("17.0.9.0.9"), "17.0.9") == 0
    assert target("jdk-17.0.9") == "jdk" and target("1.8.0.392") == "1.8.0.392"  # Schemes other than java aren't remapped
