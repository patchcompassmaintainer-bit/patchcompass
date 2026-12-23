"""Library version comparison and OSV affected-range evaluation. Pure functions that don't touch the DB.

Versions we can't compare aren't guessed at; the verdict is left to OSV's match result.
"""

import math
import re
from dataclasses import dataclass

from packaging.version import InvalidVersion, Version

from .i18n import msg
from .matching import AFFECTED, NOT_AFFECTED, UNKNOWN

MSG = {k: msg(f"p.{k}") for k in ("in_range", "listed", "osv_only", "conflict", "no_compare", "no_fix", "unverified")}
# Omitted parts like in 13.0 count as 0 (same as OSV matching)
_SEMVER = re.compile(r"v?(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?(?:\.(0|[1-9]\d*))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?")


def semver_key(version: str):
    m = _SEMVER.fullmatch(version.strip())
    if not m:
        return None
    pre = (1,) if m[4] is None else (0, *((0, int(p), "") if p.isdigit() else (1, 0, p) for p in m[4].split(".")))
    return int(m[1]), int(m[2] or 0), int(m[3] or 0), pre


def numeric_key(version: str):
    """Purely numeric versions like 1.2.10. Versions with qualifiers like Maven's (-RC1, .Final) aren't compared."""
    if not re.fullmatch(r"\d+(\.\d+)*", version.strip()):
        return None
    parts = [int(p) for p in version.strip().split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def pep440_key(version: str):
    try:
        return Version(version)
    except InvalidVersion:
        return None


# Version ordering per ecosystem. Kinds not here aren't compared
ORDER = {"npm": semver_key, "Go": semver_key, "crates.io": semver_key, "PyPI": pep440_key,
         "Maven": numeric_key, "NuGet": numeric_key, "RubyGems": numeric_key, "Packagist": numeric_key}


def prerelease(key) -> bool:
    if isinstance(key, Version):
        return key.is_prerelease
    return len(key) == 4 and isinstance(key[3], tuple) and key[3] != (1,)


def same_name(ecosystem: str, a: str, b: str) -> bool:
    if ecosystem == "PyPI":
        a, b = (re.sub(r"[-_.]+", "-", x.lower()) for x in (a, b))
    return a == b


def _entries(record: dict, ecosystem: str, name: str) -> list[dict]:
    return [a for a in record.get("affected") or [] if (a.get("package") or {}).get("ecosystem") == ecosystem
            and same_name(ecosystem, (a.get("package") or {}).get("name", ""), name)]


def _key_for(range_type: str, ecosystem: str):
    return semver_key if range_type == "SEMVER" else ORDER.get(ecosystem) if range_type == "ECOSYSTEM" else None


def in_range(events: list[dict], version: str, key) -> tuple[bool | None, str | None]:
    """Walk events in version order per the OSV spec. (in range?, fix for that range). (None, None) if not comparable."""
    target = key(version)
    if target is None:
        return None, None
    parsed = []
    for e in events:
        for kind in ("introduced", "fixed", "last_affected"):
            if kind in e:
                k = (0,) if kind == "introduced" and e[kind] == "0" else (1, key(str(e[kind])))
                if k[0] and k[1] is None:
                    return None, None
                parsed.append((k, kind, str(e[kind])))
    parsed.sort(key=lambda p: p[0])
    affected, fixed = False, None
    for k, kind, value in parsed:
        if kind == "introduced" and (1, target) >= k:
            affected, fixed = True, None
        elif kind == "fixed" and (1, target) >= k:
            affected = False
        elif kind == "last_affected" and (1, target) > k:
            affected = False
        elif kind == "fixed" and affected and fixed is None:
            fixed = value
    return affected, fixed if affected else None


@dataclass(frozen=True)
class Result:
    status: str
    reason: str
    fixed_version: str | None = None


def evaluate(record: dict, ecosystem: str, name: str, version: str) -> Result:
    """Whether one OSV record affects the version. UNKNOWN if any range can't be compared."""
    fixes, unknown, listed = [], False, False
    for entry in _entries(record, ecosystem, name):
        listed |= version in (entry.get("versions") or [])
        ranges = [r for r in entry.get("ranges") or [] if r.get("type") != "GIT"]
        unknown |= not ranges and not entry.get("versions")
        for r in ranges:
            key = _key_for(r.get("type", ""), ecosystem)
            hit, fixed = in_range(r.get("events") or [], version, key) if key else (None, None)
            if hit is None:
                unknown = True
            elif hit:
                fixes.append(fixed)
    if fixes:
        key = ORDER.get(ecosystem) or semver_key
        known = sorted((f for f in fixes if f and key(f) is not None), key=key)
        return Result(AFFECTED, MSG["in_range"], known[0] if known and None not in fixes else None)
    if listed:
        return Result(AFFECTED, MSG["listed"])
    return Result(UNKNOWN if unknown or not _entries(record, ecosystem, name) else NOT_AFFECTED, "")


def judge(record: dict, ecosystem: str, name: str, version: str) -> Result:
    """Check records OSV matched to this version against their ranges. Mismatches become "undetermined"."""
    r = evaluate(record, ecosystem, name, version)
    fixes = ", ".join(sorted(_fixes(record, ecosystem, name))) or None  # If not comparable, list the fix versions per release line
    if r.status == AFFECTED:
        return r if r.fixed_version or r.reason != MSG["listed"] else Result(AFFECTED, r.reason, fixes)
    if r.status == UNKNOWN:
        return Result(AFFECTED, MSG["osv_only"], fixes)
    return Result(UNKNOWN, MSG["conflict"])


def _fixes(record: dict, ecosystem: str, name: str) -> set[str]:
    fixed = {str(e["fixed"]) for a in _entries(record, ecosystem, name) for rng in a.get("ranges") or []
             for e in rng.get("events") or [] if "fixed" in e}
    if ecosystem == "Go":  # OSV omits the v, but Go module versions look like v1.2.4 (usable as-is with go get)
        return {f if f.startswith("v") else f"v{f}" for f in fixed}
    return fixed


def recommend(ecosystem: str, name: str, version: str, records: list[dict], hits: dict[str, set]) -> tuple[str | None, str]:
    """Smallest version resolving all known records. hits: versions queried in OSV and ids of matched records.

    Choose a version unaffected per ranges and with no OSV match. Unqueried ones return as unchecked (worker checks them).
    """
    key = ORDER.get(ecosystem)
    if not key or key(version) is None:
        return None, MSG["no_compare"]
    current = key(version)
    candidates = {c for r in records for c in _fixes(r, ecosystem, name)}
    # If a stable release is in use, don't recommend prereleases
    usable = [c for c in candidates if key(c) is not None and key(c) > current and (prerelease(current) or not prerelease(key(c)))]
    for c in sorted(usable, key=key):
        if hits.get(c) or any(evaluate(r, ecosystem, name, c).status == AFFECTED for r in records):
            continue
        return c, "" if c in hits else MSG["unverified"]
    return None, MSG["no_fix"]


# CVSS 3.x base score. OSV only has the vector, so compute it
_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44}, "UI": {"N": .85, "R": .62},
      "C": {"H": .56, "L": .22, "N": 0}, "I": {"H": .56, "L": .22, "N": 0}, "A": {"H": .56, "L": .22, "N": 0}}
_PR = {"U": {"N": .85, "L": .62, "H": .27}, "C": {"N": .85, "L": .68, "H": .5}}


def _roundup(x: float) -> float:
    n = round(x * 100000)
    return n / 100000 if n % 10000 == 0 else (math.floor(n / 10000) + 1) / 10


def cvss3_score(vector: str) -> float | None:
    if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        scope = m["S"]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        exploit = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * _PR[scope][m["PR"]] * _W["UI"][m["UI"]]
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min(impact + exploit if scope == "U" else 1.08 * (impact + exploit), 10))


# Used for priority when only GitHub's rating exists (not displayed)
SEVERITY_FLOOR = {"CRITICAL": 9.0, "HIGH": 7.0, "MODERATE": 4.0, "MEDIUM": 4.0, "LOW": 0.1}
