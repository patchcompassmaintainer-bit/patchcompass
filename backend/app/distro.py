"""OS package checks. Pure functions that do not touch the DB.

Distributions backport fixes to older versions, so we compare against the fixed package version the OS
publishes, not the upstream version. Comparison rules follow dpkg / rpm.
"""

import re
from dataclasses import dataclass
from functools import cmp_to_key

from .i18n import msg
from .matching import AFFECTED, NOT_AFFECTED, OTHER_PRODUCT, UNKNOWN, Verdict
from .versions import branch, cycle_of, upstream_part

SUPPORTED_OS = {
    "ubuntu": ["20.04", "22.04", "24.04", "26.04"],
    "debian": ["12", "13"],
    "rhel": ["8", "9", "10"],
    "almalinux": ["8", "9", "10"],
    "rocky": ["8", "9", "10"],
}
OS_KEYS = [f"{name}:{v}" for name, versions in SUPPORTED_OS.items() for v in versions]
LABEL = {"ubuntu": "Ubuntu", "debian": "Debian", "rhel": "Red Hat", "almalinux": "AlmaLinux", "rocky": "Rocky Linux"}
DEB = {"ubuntu", "debian"}


def family(os: str) -> str:
    return os.split(":")[0]


# ---- Version comparison ----

def _epoch(v: str) -> tuple[int, str]:
    m = re.match(r"(\d+):(.*)", v, re.S)
    return (int(m[1]), m[2]) if m else (0, v)


def _cmp(a, b) -> int:
    return (a > b) - (a < b)


def _deb_part(a: str, b: str) -> int:
    def order(c: str) -> int:
        return -1 if c == "~" else ord(c) if c.isalpha() else ord(c) + 256 if c else 0

    while a or b:
        na, nb = re.match(r"\D*", a)[0], re.match(r"\D*", b)[0]
        for i in range(max(len(na), len(nb))):
            if r := _cmp(order(na[i:i + 1]), order(nb[i:i + 1])):
                return r
        a, b = a[len(na):], b[len(nb):]
        da, db = re.match(r"\d*", a)[0], re.match(r"\d*", b)[0]
        if r := _cmp(int(da or 0), int(db or 0)):
            return r
        a, b = a[len(da):], b[len(db):]
    return 0


def deb_compare(a: str, b: str) -> int:
    (ea, a), (eb, b) = _epoch(a.strip()), _epoch(b.strip())
    ua, _, ra = a.rpartition("-") if "-" in a else (a, "", "")
    ub, _, rb = b.rpartition("-") if "-" in b else (b, "", "")
    return _cmp(ea, eb) or _deb_part(ua, ub) or _deb_part(ra, rb)


def _rpm_part(a: str, b: str) -> int:
    ta, tb = (re.findall(r"\d+|[a-zA-Z]+|~|\^", s) for s in (a, b))
    for i in range(max(len(ta), len(tb))):
        x, y = ta[i] if i < len(ta) else None, tb[i] if i < len(tb) else None
        if x == y:
            continue
        if "~" in (x, y):
            return -1 if x == "~" else 1
        if "^" in (x, y):  # ^ sorts after the end of the string but before any other character
            return (1 if y is None else -1) if x == "^" else (-1 if x is None else 1)
        if x is None or y is None:
            return -1 if x is None else 1
        if x.isdigit() != y.isdigit():
            return 1 if x.isdigit() else -1
        if r := _cmp(int(x), int(y)) if x.isdigit() else _cmp(x, y):
            return r
    return 0


def rpm_compare(a: str, b: str) -> int:
    (ea, a), (eb, b) = _epoch(a.strip()), _epoch(b.strip())
    (va, _, ra), (vb, _, rb) = a.partition("-"), b.partition("-")
    return _cmp(ea, eb) or _rpm_part(va, vb) or (_rpm_part(ra, rb) if ra and rb else 0)


# ---- Package names ----

def package_names(templates: list[str], version: str) -> list[str]:
    """postgresql-{major} -> postgresql-16, php{minor} -> php8.3"""
    b = branch(upstream_part(version))
    if not b:
        return [t for t in templates if "{" not in t]
    return [t.replace("{major}", str(b[0])).replace("{minor}", f"{b[0]}.{b[1]}") for t in templates]


def package_pattern(templates: list[str]) -> str:
    """Regex matching package names across the whole catalog. Used to narrow what we ingest."""
    parts = {re.escape(t).replace(r"\{major\}", r"\d+").replace(r"\{minor\}", r"\d+\.\d+") for t in templates}
    return "(?:" + "|".join(sorted(parts)) + ")"


# ---- Evaluation ----

@dataclass(frozen=True)
class Status:
    """One row of distro_status"""
    os: str
    package: str
    status: str
    fixed_version: str | None = None
    stream: str | None = None
    note: str = ""
    minor: bool = False


# Version strings that identify a third-party repository
_EXTERNAL = re.compile(r"sury|ppa|pgdg|nodesource|\.ngx|\.remi|maria~|\drl\d|~bpo\d"
                       r"|~(?:focal|jammy|noble|resolute|bookworm|trixie)\d*(?![a-z])", re.I)


def evaluate(version: str, os: str, packages: list[str], stream_mode: str, rows: list[Status],
             known: set[tuple], recent: bool = False) -> tuple[Verdict, bool]:
    """Returns (verdict, whether the OS rates the impact as minor).

    rows is the data for the target CVE. known is the set of streams and versions confirmed, across all CVEs, as shipped by the OS;
    built by known_streams(). Used so that packages from third-party repos are not wrongly marked "not affected" from OS data.
    """
    name = LABEL[family(os)]
    fallbacks = [os, os.replace(family(os), "rhel")] if family(os) in ("almalinux", "rocky") else [os]
    package = next((p for p in packages if any(k[0] in fallbacks and k[1] == p for k in known)), None)
    if not package:
        return Verdict(UNKNOWN, msg("d.not_package", name), name), False

    if _EXTERNAL.search(version):
        return Verdict(UNKNOWN, msg("d.external", name), name), False

    module, stream = ".module" in version, _stream(version, stream_mode)
    # If the OS ships the same stream, treat it as an OS package and compare by version even across streams (rebase).
    # Modules have several streams side by side, so always compare only within the same stream.
    shipped = not module and any((o, package, False, stream) in known for o in fallbacks)

    upstream = upstream_part(version)
    versions = {k[3] for k in known if k[0] in fallbacks and k[1:3] == (package, "version")}
    epochs = {k[3] for k in known if k[0] in fallbacks and k[1:3] == (package, "epoch")}
    if epochs and _epoch(version)[0] > max(epochs):
        # epoch is compared before the version, so even an old third-party version would count as newer than the OS fix
        return Verdict(UNKNOWN, msg("d.unconfirmed", name), name), False
    # Whether the version, in the stream in use, is within the range confirmed as shipped by the OS
    confirmed = shipped and any(_stream(v, stream_mode) == stream and deb_compare(upstream, v) <= 0 for v in versions)

    unmatched = False
    for key in fallbacks:  # Compatible OSes prefer their own fix data, falling back to RHEL's
        source = LABEL[family(key)]
        mine = [r for r in rows if r.os == key and r.package == package]
        fixes = [r for r in mine if r.status == "fixed" and (".module" in r.fixed_version) == module]
        usable = fixes if shipped else [r for r in fixes if _stream(r.fixed_version, stream_mode) == stream]
        if usable:
            verdict = _compare_fix(version, os, usable, source, foreign=key != os)
            if verdict.status == NOT_AFFECTED and not module and not confirmed \
                    and all(deb_compare(upstream, upstream_part(r.fixed_version)) > 0 for r in usable):
                # Even in the same stream, OS fixes are only in OS builds. E.g. third-party 8.3.10 lacks the fix backported to 8.3.6
                return Verdict(UNKNOWN, msg("d.unconfirmed", name), name), False
            return verdict, False
        unmatched |= any(r.status == "fixed" for r in mine)
        states = [r for r in mine if r.status != "fixed"
                  and (_stream(r.stream, stream_mode) == stream if module and r.stream else not module and not r.stream)]
        if states:
            # If there are several, affected takes precedence
            r = min(states, key=lambda s: ["affected", "unknown", "not_affected"].index(s.status))
            if r.status == "not_affected" and not module and not confirmed:
                # The OS's "not affected" applies to OS builds, not to newer streams from third-party repos
                return Verdict(UNKNOWN, msg("d.unconfirmed", name), name), False
            if r.status == "not_affected":
                return Verdict(NOT_AFFECTED, msg("d.not_affected", name), source), False
            if r.status == "affected":
                return Verdict(AFFECTED, msg("d.no_fix_note", name, r.note) if r.note else msg("d.no_fix", name), source), r.minor
            return Verdict(UNKNOWN, msg("d.investigating", name), source), False
    if not shipped and not module:
        return Verdict(UNKNOWN, msg("d.other_stream", name), name), False
    if unmatched:
        return Verdict(UNKNOWN, msg("d.no_stream_fix", name), name), False
    if family(os) == "ubuntu" and not recent and confirmed:
        # Ubuntu lists every CVE affecting each package. Right after publication it may be unassessed, so exclude it
        return Verdict(NOT_AFFECTED, msg("d.ubuntu_unlisted"), name), False
    return Verdict(UNKNOWN, msg("d.no_data", name), name), False


def known_streams(rows, stream_mode: str) -> set[tuple]:
    """Build evaluate's known from (os, package, fixed_version) rows."""
    known = set()
    for os, package, fixed in rows:
        known.add((os, package, None, None))
        if fixed:
            known.add((os, package, ".module" in fixed, _stream(fixed, stream_mode)))
            known.add((os, package, "epoch", _epoch(fixed)[0]))
            if ".module" not in fixed:
                known.add((os, package, "version", upstream_part(fixed)))
    return known


def _stream(version: str, mode: str):
    b = branch(upstream_part(version))
    return b and (b[0] if mode == "major" else b)


def combine(upstream: Verdict, os_verdict: Verdict, version: str, releases: list[dict] = ()) -> Verdict:
    """Even if outside the upstream range, trust the OS when it names that version as affected."""
    if upstream.status != NOT_AFFECTED and upstream.reason != UNASSESSED:
        return os_verdict
    if os_verdict.status != AFFECTED:
        return upstream if upstream.status == NOT_AFFECTED else os_verdict

    if ".module" in version and upstream.reason in (OTHER_PRODUCT.reason, UNASSESSED):
        return os_verdict  # No upstream data, and the OS has shipped a fix in the same module stream

    def line(v: str):
        # If upstream gives ranges for its own product, a fix in another minor may just be a bulk update to a newer version.
        # If not (e.g. a bundled component's vulnerability), trust a fix in the same release line, like 18.13 vs 18.20.
        v = upstream_part(v)
        silent = upstream.reason in (OTHER_PRODUCT.reason, UNASSESSED)
        cycle = cycle_of(v, releases) if silent else None
        return cycle["cycle"] if cycle else branch(v)

    fixes = os_verdict.fixes or ((os_verdict.fixed_version,) if os_verdict.fixed_version else ())
    if fixes and not any(line(f) == line(version) for f in fixes):
        return upstream  # A vulnerability introduced and fixed in a newer stream. Not present in the stream in use
    return os_verdict


UNASSESSED = msg("m.unassessed")


def _without_build(version: str) -> str:
    """2.4.37-39.module+el8.4.0+12865+a7065a39.1 -> 2.4.37-39.1"""
    return re.sub(r"\.alma(\.\d+)?$", "", re.sub(r"\.module[+_]el[\w.]+\+\d+\+[0-9a-f]+", "", version))


def _compare_fix(version: str, os: str, rows: list[Status], source: str, foreign: bool = False) -> Verdict:
    base = deb_compare if family(os) in DEB else rpm_compare

    def compare(a: str, b: str) -> int:
        # Module build numbers differ per OS, so don't compare them when borrowing a compatible OS's data
        return base(_without_build(a), _without_build(b)) if foreign and ".module" in a else base(a, b)

    ordered = sorted(rows, key=cmp_to_key(lambda a, b: compare(a.fixed_version, b.fixed_version)))
    low, high = ordered[0], ordered[-1]
    if compare(version, high.fixed_version) >= 0:
        return Verdict(NOT_AFFECTED, msg("m.fixed_in", high.fixed_version), source)
    if compare(version, low.fixed_version) < 0:
        reason = msg("d.older_note", high.fixed_version, high.note) if high.note else msg("d.older", high.fixed_version)
        return Verdict(AFFECTED, reason, source, high.fixed_version,
                       fixes=tuple(r.fixed_version for r in ordered))
    return Verdict(UNKNOWN, msg("d.multiple", low.fixed_version, high.fixed_version), source, high.fixed_version)
