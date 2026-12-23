"""ライブラリの版の比較と、OSV の影響範囲の評価。DB に触れない純粋関数。

比べ方が分からない版は推測で比べず、判定を OSV の照合結果に任せる。
"""

import math
import re
from dataclasses import dataclass

from packaging.version import InvalidVersion, Version

from .i18n import msg
from .matching import AFFECTED, NOT_AFFECTED, UNKNOWN

MSG = {k: msg(f"p.{k}") for k in ("in_range", "listed", "osv_only", "conflict", "no_compare", "no_fix", "unverified")}
# 13.0 のように省いた桁は 0 とみなす (OSV の照合と同じ)
_SEMVER = re.compile(r"v?(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?(?:\.(0|[1-9]\d*))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?")


def semver_key(version: str):
    m = _SEMVER.fullmatch(version.strip())
    if not m:
        return None
    pre = (1,) if m[4] is None else (0, *((0, int(p), "") if p.isdigit() else (1, 0, p) for p in m[4].split(".")))
    return int(m[1]), int(m[2] or 0), int(m[3] or 0), pre


def numeric_key(version: str):
    """1.2.10 のような数字だけの版。Maven などの修飾子 (-RC1, .Final) を含む版は比べない。"""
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


# エコシステムごとの版の並べ方。ここにない種類は比べない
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
    """OSV の仕様どおりに events を版の順に並べてたどる。(該当するか, その区間の修正版)。比べられなければ (None, None)。"""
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
    """1つの OSV 記録が、その版に影響するか。比べられない範囲があれば UNKNOWN。"""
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
    """OSV がこの版に該当すると返した記録を、範囲の記載と照らし合わせる。食い違いは「判定不能」にする。"""
    r = evaluate(record, ecosystem, name, version)
    fixes = ", ".join(sorted(_fixes(record, ecosystem, name))) or None  # 比べられないときは、系列ごとの修正版を並べる
    if r.status == AFFECTED:
        return r if r.fixed_version or r.reason != MSG["listed"] else Result(AFFECTED, r.reason, fixes)
    if r.status == UNKNOWN:
        return Result(AFFECTED, MSG["osv_only"], fixes)
    return Result(UNKNOWN, MSG["conflict"])


def _fixes(record: dict, ecosystem: str, name: str) -> set[str]:
    fixed = {str(e["fixed"]) for a in _entries(record, ecosystem, name) for rng in a.get("ranges") or []
             for e in rng.get("events") or [] if "fixed" in e}
    if ecosystem == "Go":  # OSV は v なしで書くが、Go のモジュールの版は v1.2.4 の形 (go get にそのまま使える)
        return {f if f.startswith("v") else f"v{f}" for f in fixed}
    return fixed


def recommend(ecosystem: str, name: str, version: str, records: list[dict], hits: dict[str, set]) -> tuple[str | None, str]:
    """既知の記録をすべて解消する最小の版。hits は OSV に問い合わせ済みの版と、該当した記録の id。

    範囲の記載で影響がなく、OSV も該当なしとした版を選ぶ。まだ問い合わせていない版は、未確認として返す (worker が確かめる)。
    """
    key = ORDER.get(ecosystem)
    if not key or key(version) is None:
        return None, MSG["no_compare"]
    current = key(version)
    candidates = {c for r in records for c in _fixes(r, ecosystem, name)}
    # 使用中が正式版なら、プレリリース版は勧めない
    usable = [c for c in candidates if key(c) is not None and key(c) > current and (prerelease(current) or not prerelease(key(c)))]
    for c in sorted(usable, key=key):
        if hits.get(c) or any(evaluate(r, ecosystem, name, c).status == AFFECTED for r in records):
            continue
        return c, "" if c in hits else MSG["unverified"]
    return None, MSG["no_fix"]


# CVSS 3.x の基本値。OSV はベクトルだけを持つため計算する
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


# GitHub の評価だけがあるときに、優先度の判定に使う値 (表示はしない)
SEVERITY_FLOOR = {"CRITICAL": 9.0, "HIGH": 7.0, "MODERATE": 4.0, "MEDIUM": 4.0, "LOW": 0.1}
