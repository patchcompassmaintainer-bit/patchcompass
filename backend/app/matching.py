"""CVE がインストール済みバージョンに影響するかの判定。DB に触れない純粋関数。

1. NVD の CPE 設定があればそれを使う
2. なければ CVE 発行元 (CNA) の affected を使う (NVD は全 CVE に CPE を付けなくなったため)
3. どちらでも決められなければ unknown。「影響なし」とは表示しない
"""

import re
from dataclasses import dataclass, replace

from .i18n import msg
from .versions import JAVA_SCHEMES, branch, compare, cycle_of, java, java_label, parse, target

AFFECTED, NOT_AFFECTED, UNKNOWN = "affected", "not_affected", "unknown"
_RANK = {AFFECTED: 2, UNKNOWN: 1, NOT_AFFECTED: 0}
_NON_LINUX = {"microsoft", "apple"}
_OTHER_SCHEME = msg("m.other_scheme")


@dataclass(frozen=True)
class Verdict:
    status: str
    reason: str
    source: str
    fixed_version: str | None = None
    same_branch: bool = False  # 使用中の系列 (major.minor) だけを指す範囲に一致したか
    from_branch: bool = False  # 使用中の系列から始まり、次の系列まで続く範囲に一致したか
    fixes: tuple[str, ...] = ()  # OS の修正版が複数あるときの、すべての版


NON_LINUX = msg("m.non_linux")
OTHER_PRODUCT = Verdict(NOT_AFFECTED, msg("m.other_product"), "NVD")


def _worst(verdicts: list[Verdict]) -> Verdict:
    return max(verdicts, key=lambda v: _RANK[v.status])


def evaluate(version: str, install_type: str, cpes: list[str], cna_products: list[str],
             configurations: list, affected: list, scheme: str = "") -> Verdict:
    """scheme は版の体系。JAVA_SCHEMES なら 8u392 などを読み、Oracle の「最後の影響版」の書き方に従う。"""
    current = target(version, install_type, scheme)
    if parse(current) is None:
        return Verdict(UNKNOWN, msg("m.bad_version", version), "-")
    nvd = _from_nvd(current, set(cpes), configurations, scheme)
    cna = _from_cna(current, {p.lower() for p in cna_products}, affected, scheme)
    if nvd and cna and nvd.status == NOT_AFFECTED and cna.status == AFFECTED and _only_exact(set(cpes), configurations):
        nvd = None  # NVD が代表の版 (22.22.3 など) だけを挙げているときは、範囲で示す発行元を採る (CVE-2026-48615)
    if nvd and cna and nvd.status == NOT_AFFECTED and cna.status == AFFECTED \
            and (cna.same_branch or cna.from_branch and not _fixed_in_line(current, set(cpes), configurations)):
        # CVE-2023-3446 のように NVD の範囲が狭すぎる例がある。発行元の範囲が大ざっぱなだけなら NVD を採る
        nvd = Verdict(UNKNOWN, msg("m.conflict", cna.reason), "NVD / CNA", cna.fixed_version)
    verdict = (nvd or cna
               # NVD が分析済みで自製品が対象に無い = 「Tomcat 上の Jenkins」など他製品の脆弱性
               or (OTHER_PRODUCT if configurations else None)
               or Verdict(UNKNOWN, msg("m.no_data"), "-"))
    if install_type == "distro" and verdict.status == AFFECTED:
        # ディストリは旧版に修正を移植するため、本家の範囲だけでは断定できない
        return Verdict(UNKNOWN, msg("m.backport", verdict.reason),
                       verdict.source, verdict.fixed_version)
    return verdict


def unassessed(version: str, cpes: list[str], cna_products: list[str], configurations: list, affected: list,
               releases: list[dict], scheme: str = "") -> bool:
    """影響範囲が使用中より新しい系列だけを挙げ、使用中の系列に触れていないか。version は target() 済みのもの。

    サポートが終わった系列は発行元が評価しないため、終了後に公開された CVE では「範囲外」が「影響なし」を意味しない。
    """
    names = {p.lower() for p in cna_products}
    jv = scheme in JAVA_SCHEMES
    norm = java if jv else str
    found, ends = [], []  # ends は「その版は含まない」上限
    for m in (m for conf in configurations for node in conf.get("nodes", []) for m in node.get("cpeMatch", [])):
        parts = _split_cpe(m["criteria"])
        if ":".join(parts[3:5]) in cpes and not (jv and parts[9] == _PERF):
            found += [_java_cpe(*parts[5:7]) if jv else parts[5], *(norm(m[k]) for k in _BOUND_KEYS if m.get(k))]
            ends.append(m.get("versionEndExcluding") and norm(m["versionEndExcluding"]))
    entries = _ours(names, affected)
    for entry in [_java_entry(e, "java") for e in entries] if jv else entries:
        for v in entry.get("versions") or []:
            for x in (v.get("version"), v.get("lessThanOrEqual"), *(c.get("at") for c in v.get("changes") or [])):
                for op, bound in re.findall(r"([<>=]*)\s*v?(\d[\w.-]*)", x or ""):
                    (ends if op == "<" else found).append(bound)
            ends.append(v.get("lessThan"))
    found = [x for x in found if x and x != "0" and parse(x)]
    own = cycle_of(version, releases)
    # 「13.0 未満」は 12 系の終わりを表すだけで、13 系の評価ではない
    found += [x for x in ends if x and parse(x) and not (own and compare(x, own["cycle"]) == 0)]
    return not any(cycle_of(x, releases) == own for x in found) and any(compare(x, version) == 1 for x in found)


_BOUND_KEYS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding")


# ---- NVD ----

def _split_cpe(cpe: str) -> list[str]:
    return [re.sub(r"\\(.)", r"\1", p) for p in re.split(r"(?<!\\):", cpe)]


def _fixed_in_line(version: str, cpes: set[str], configurations: list) -> bool:
    """NVD が使用中の系列の修正版を挙げていて、使用中の版がそれ以降か。"""
    ends = [m.get("versionEndExcluding") for c in configurations for n in c.get("nodes", []) for m in n.get("cpeMatch", [])
            if m.get("vulnerable") and ":".join(m["criteria"].split(":")[3:5]) in cpes]
    return any(e and branch(e) == branch(version) and compare(version, e) in (0, 1) for e in ends)


def _only_exact(cpes: set[str], configurations: list) -> bool:
    parts = [_split_cpe(m["criteria"]) for conf in configurations for node in conf.get("nodes", [])
             for m in node.get("cpeMatch", []) if m.get("vulnerable")]
    return all(p[5] not in ("*", "-") and p[10] not in ("windows", "macos", "mac_os_x") for p in parts if ":".join(p[3:5]) in cpes)


def _from_nvd(version: str, cpes: set[str], configurations: list, scheme: str = "") -> Verdict | None:
    verdicts = []
    for conf in configurations:
        nodes = conf.get("nodes", [])
        for i, node in enumerate(nodes):
            for m in node.get("cpeMatch", []):
                parts = _split_cpe(m["criteria"])
                if not m.get("vulnerable") or ":".join(parts[3:5]) not in cpes or scheme == "java" and parts[9] == _PERF:
                    continue  # Oracle Java SE の通常版は、Performance Pack だけの脆弱性を受けない
                if parts[10] in ("windows", "macos", "mac_os_x"):
                    verdicts.append(Verdict(NOT_AFFECTED, NON_LINUX, "NVD"))
                    continue
                v = _match_cpe(version, m, parts, scheme)
                if scheme == "openjdk" and parts[9] == _PERF:
                    v = _perf(v)
                if v.status == AFFECTED and conf.get("operator") == "AND":
                    others = [c["criteria"] for j, n in enumerate(nodes) if j != i for c in n.get("cpeMatch", [])]
                    v = _apply_platform(v, others)
                verdicts.append(v)
    # 商用版の "R22" など別体系の範囲は、自製品の体系の範囲が他にあれば無視する
    same_scheme = [v for v in verdicts if v.reason != _OTHER_SCHEME]
    return _worst(same_scheme or verdicts) if verdicts else None


def _apply_platform(v: Verdict, others: list[str]) -> Verdict:
    if not others:
        return v
    split = [_split_cpe(c) for c in others]
    if all(p[2] == "o" and p[3] in _NON_LINUX for p in split):
        return Verdict(NOT_AFFECTED, NON_LINUX, v.source)
    names = ", ".join(sorted({p[4] for p in split})[:3])
    return Verdict(UNKNOWN, msg("m.platform", v.reason, names), v.source, v.fixed_version)


def _match_cpe(version: str, m: dict, parts: list[str], scheme: str = "") -> Verdict:
    cpe_version, update = parts[5], parts[6]
    if scheme in JAVA_SCHEMES and cpe_version not in ("*", "-"):
        return _up_to(version, _java_cpe(cpe_version, update), "NVD")
    if cpe_version not in ("*", "-"):
        exact = cpe_version if update in ("*", "-") else cpe_version + update
        candidates = {version}
        if update == "*":
            candidates.add(re.sub(r"p\d+$", "", version))  # OpenSSH 9.3p1 は 9.3:* に一致
        hit = any(compare(c, exact) == 0 for c in candidates)
        if not hit and _portable_tie(version, exact):
            return Verdict(UNKNOWN, msg("m.portable_exact", exact, version), "NVD")
        return Verdict(AFFECTED if hit else NOT_AFFECTED, msg("m.exact", exact), "NVD")

    bounds = [(op, m[key]) for key, op in (
        ("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
        ("versionEndIncluding", "<="), ("versionEndExcluding", "<")) if m.get(key)]
    if scheme in JAVA_SCHEMES:  # 「*:update19 かつ 1.6.0 以下」は 6u19 以下
        bounds = [(op, _java_cpe(b, update) if op[0] == "<" else java(b)) for op, b in bounds]
    if not bounds:
        return Verdict(UNKNOWN, msg("m.no_range"), "NVD")
    if any(re.match(r"[a-z]", b, re.I) for _, b in bounds):
        return Verdict(UNKNOWN, _OTHER_SCHEME, "NVD")
    return _in_range(version, bounds, "NVD", m.get("versionEndExcluding"))


def _in_range(version: str, bounds: list[tuple[str, str]], source: str, fixed: str | None) -> Verdict:
    label = " ".join(f"{op}{v}" for op, v in bounds)
    hit, tie = True, False
    for op, bound in bounds:
        c = compare(version, bound)
        if c is None:
            return Verdict(UNKNOWN, msg("m.bad_range", label), source)
        if op in ("<=", "=") and c > 0 and _portable_tie(version, bound):
            tie = True
            continue
        hit &= {">=": c >= 0, ">": c > 0, "<=": c <= 0, "<": c < 0, "=": c == 0}[op]
    if hit and tie:
        return Verdict(UNKNOWN, msg("m.portable_range", label, version), source)
    return Verdict(AFFECTED if hit else NOT_AFFECTED, msg("m.range", label), source, fixed if hit else None)


def _portable_tie(version: str, bound: str) -> bool:
    """OpenSSH は 9.8p1 のような移植版だけを配布するが、NVD は「9.8 以下」とも書く。9.8p1 を含むかは CVE ごとに異なる。"""
    m = re.fullmatch(r"(\d[\d.]*)p\d+", version)
    return bool(m) and compare(m[1], bound) == 0


# ---- CNA (CVE レコードの affected) ----

def _ours(names: set[str], affected: list) -> list[dict]:
    def ours(a: dict) -> bool:  # 一般的すぎる製品名は「vendor|product」で限定できる
        product = (a.get("product") or "").strip().lower()
        return product in names or f"{(a.get('vendor') or '').strip().lower()}|{product}" in names

    return [a for src in affected for a in src.get("affectedData", []) if ours(a)]


def _from_cna(version: str, names: set[str], affected: list, scheme: str = "") -> Verdict | None:
    entries = _ours(names, affected)
    if scheme in JAVA_SCHEMES:
        entries = [e for e in (_java_entry(e, scheme) for e in entries) if e["versions"]]
        return _worst([_java_listed(version, e) or _match_entry(version, e) for e in entries]) if entries else None
    return _worst([_match_entry(version, e) for e in entries]) if entries else None


def _match_entry(version: str, entry: dict) -> Verdict:
    platforms = " ".join(entry.get("platforms") or []).lower()
    if platforms and "windows" in platforms and not re.search(r"linux|unix|all|x86|arm|64|32", platforms):
        return Verdict(NOT_AFFECTED, NON_LINUX, "CNA")
    default = entry.get("defaultStatus", "unknown")
    hits: list[Verdict] = []
    branch_hit, branch_fix = False, None
    uppers: list[str] = []
    if pinned := _pinned_line(version, entry):
        hits.append(pinned)
    for v in entry.get("versions") or []:
        ranges = _cna_ranges(v)
        if ranges is None:
            if v.get("status") == "affected":
                hits.append(Verdict(UNKNOWN, msg("m.bad_affected", v.get("version")), "CNA"))
            continue
        for bounds in ranges:
            uppers += [b for op, b in bounds if op in ("<", "<=", "=")]
            # 「4.* 未満」の上限は便宜上の値で、修正版ではない
            fixed = None if _WILDCARD.fullmatch(v.get("lessThan") or "") else next((b for op, b in bounds if op == "<"), None)
            r = _in_range(version, bounds, "CNA", fixed) if bounds else Verdict(AFFECTED, msg("m.all_versions"), "CNA")
            whole = _WILDCARD.fullmatch(v.get("lessThan") or "")  # 「18.0 以上 18.* 未満」は 18 系を名指ししている
            named = whole and parse(v.get("version")) and whole[1] == str(branch(version)[0]) == str(branch(v["version"])[0])
            if v.get("status") == "affected" and bounds and (named or all(branch(b) == branch(version) for _, b in bounds)):
                branch_hit |= r.status == AFFECTED
                r = replace(r, same_branch=True)
                if fixed and compare(version, fixed) in (0, 1):
                    branch_fix = fixed
            elif v.get("status") == "affected" and any(op == ">=" and branch(b) == branch(version) for op, b in bounds):
                r = replace(r, from_branch=True)  # 「7.0.0 以上 7.2.6 未満」は、使用中の系列 (7.0) も評価している
            if r.status == UNKNOWN:
                hits.append(r)
            elif r.status == AFFECTED:
                hits.append(_apply_changes(version, v, r))
    if branch_fix and not branch_hit:
        # 「1.30.0〜1.30.9未満」と「0.8以降すべて」の併記では、自系列の修正版を優先する
        return Verdict(NOT_AFFECTED, msg("m.fixed_in", branch_fix), "CNA")
    if hits:
        # 「影響なし」の明示より「影響あり」を優先し、見落としを防ぐ
        return _worst(sorted(hits, key=lambda h: not h.same_branch))
    if default == "affected":
        return Verdict(AFFECTED, msg("m.not_listed_fixed"), "CNA")
    if default == "unaffected" or _is_past_fix(version, uppers):
        return Verdict(NOT_AFFECTED, msg("m.out_of_range"), "CNA")
    return Verdict(UNKNOWN, msg("m.not_assessed"), "CNA")


def _pinned_line(version: str, entry: dict) -> Verdict | None:
    """Node.js は {version: 22.23.1, lessThanOrEqual: 22.23.1} で「22 系は 22.23.1 まで影響」を表す。"""
    pins = [v["version"] for v in entry.get("versions") or []
            if v.get("status") == "affected" and parse(v.get("version")) and v["version"] == v.get("lessThanOrEqual")]
    line = [p for p in pins if branch(p) == branch(version)] or [p for p in pins if branch(p)[0] == branch(version)[0]]
    above = [p for p in line if compare(version, p) < 0]
    return Verdict(AFFECTED, msg("m.pinned", above[0]), "CNA") if above else None


_WILDCARD = re.compile(r"v?(\d+(?:\.\d+)*)\.\*")


def _expand(op: str, bound: str) -> list[tuple[str, str]]:
    """4.* を、比較できる範囲に直す。<4.* は「4 系の終わりまで」を表す。"""
    m = _WILDCARD.fullmatch(bound)
    if not m:
        return [(op, bound)]
    *head, last = m[1].split(".")
    following = ".".join([*head, str(int(last) + 1)])
    return {"<": [("<", following)], "<=": [("<", following)], ">": [(">=", following)], ">=": [(">=", m[1])],
            "=": [(">=", m[1]), ("<", following)]}[op]


def _cna_ranges(v: dict) -> list[list[tuple[str, str]]] | None:
    raw = (v.get("version") or "").strip()
    if re.search(r"[<>=]", raw):  # ">= 3.0.0, < 3.0.17" 形式
        bounds = re.findall(r"(>=|<=|<|>|=)\s*v?([^\s,<>=]+)", raw)
        bounds = [e for op, b in bounds for e in _expand(op, b)]
        return [bounds] if bounds and all(parse(b) for _, b in bounds) else None
    bounds = []
    if raw not in ("0", "*", ""):
        if parse(raw) is None and not _WILDCARD.fullmatch(raw):
            return None
        bounds.append((">=", raw))
    if v.get("lessThan"):
        if v["lessThan"] != "*":
            bounds.append(("<", v["lessThan"]))
    elif v.get("lessThanOrEqual"):
        if v["lessThanOrEqual"] != "*":
            bounds.append(("<=", v["lessThanOrEqual"]))
    elif bounds:
        bounds = [("=", raw)]
    elif raw != "*":
        return None
    return [[e for op, b in bounds for e in _expand(op, b)]]


def _apply_changes(version: str, v: dict, hit: Verdict) -> Verdict:
    """範囲内での状態変化。[{at: 1.27.4, unaffected}, {at: 1.26.3, unaffected}] のように系列別に並ぶ。"""
    if v.get("status") != "affected":
        return Verdict(NOT_AFFECTED, msg("m.stated_unaffected"), "CNA")
    fixes = [c["at"] for c in v.get("changes") or [] if c.get("status") == "unaffected" and parse(c.get("at"))]
    if not fixes:
        return hit
    same = [f for f in fixes if branch(f) == branch(version)]
    if same:
        fixed = same[0]
        if compare(version, fixed) >= 0:
            return Verdict(NOT_AFFECTED, msg("m.fixed_in", fixed), "CNA")
        return Verdict(AFFECTED, msg("m.below", fixed), "CNA", fixed)
    if all(compare(version, f) > 0 for f in fixes):
        return Verdict(NOT_AFFECTED, msg("m.newer_than_fix"), "CNA")
    if all(compare(version, f) < 0 for f in fixes):
        fixed = min(fixes, key=lambda f: parse(f))
        return Verdict(AFFECTED, msg("m.below", fixed), "CNA", fixed)
    return Verdict(UNKNOWN, msg("m.no_branch_fix", ", ".join(fixes[:3])), "CNA")


def _is_past_fix(version: str, uppers: list[str]) -> bool:
    if not uppers:
        return False
    same = [u for u in uppers if branch(u) == branch(version)]
    results = [compare(version, u) for u in (same or uppers)]
    return all(c is not None and c >= 0 for c in results)


# ---- Java ----
# Oracle は CPU で、サポート中の各系列の「最後の影響版」だけを挙げる。8u391 は 8u391 以前、17.0.9 は 17.0.9 以前を表す。

# 8u391-perf (Enterprise Performance Pack) は、HotSpot などを新しくした別製品。Oracle の通常版には当てはめない。
# OpenJDK 8 には同じ修正が入ることも入らないこともあるため、判定不能とする
_PERF = "enterprise_performance_pack"


def _perf(v: Verdict) -> Verdict:
    if v.status != AFFECTED:
        return v
    return Verdict(UNKNOWN, msg("m.perf", v.reason), v.source)


def _java_cpe(version: str, update: str) -> str:
    """NVD は 8 系以前を 1.8.0 と更新番号 (update391、update_33、update511_b32) に分けて書く。"""
    base = java(version)
    m = re.fullmatch(r"update_?(\d+)(?:_?b\d+)?", update)
    return f"{base}.{int(m[1])}" if m and re.fullmatch(r"[5-8]\.0", base) else base


def _java_entry(entry: dict, scheme: str) -> dict:
    """「Oracle Java SE:8u391」のように製品名の付いた版から GraalVM などの他製品を除き、版をそろえる。"""
    versions = []
    for v in entry.get("versions") or []:
        prefix, _, raw = (v.get("version") or "").rpartition(":")
        if prefix and not re.fullmatch(r"(?:oracle )?java se", prefix.strip(), re.I) or "perf" in raw and scheme == "java":
            continue
        versions.append(v | {k: java(v[k]) for k in ("lessThan", "lessThanOrEqual") if v.get(k)}
                        | {"version": java(raw), "perf": "perf" in raw})
    return entry | {"versions": versions}


def _java_listed(version: str, entry: dict) -> Verdict | None:
    """範囲ではなく版だけが並ぶ、Oracle の書き方なら判定する。"""
    versions = entry["versions"]
    if any(v.get("lessThan") or v.get("lessThanOrEqual") or v.get("changes") or re.search(r"[<>=*]", v["version"])
           for v in versions):
        return None
    listed = [(_perf if v["perf"] else lambda x: x)(_up_to(version, v["version"], "CNA"))
              for v in versions if v.get("status") == "affected"]
    return _worst(listed) if listed else None


def _up_to(version: str, bound: str, source: str) -> Verdict:
    if parse(bound) is None:
        return Verdict(UNKNOWN, msg("m.bad_affected", bound), source)
    (line, interim), label = branch(bound), java_label(bound)
    if branch(version)[0] != line:
        return Verdict(NOT_AFFECTED, msg("m.other_line", label), source)
    if line >= 9 and interim:  # 9 以降の 2番目の数字は常に 0。17.1 などは誤記
        return Verdict(UNKNOWN, msg("m.bad_affected", bound), source)
    if compare(version, bound) <= 0:
        return Verdict(AFFECTED, msg("m.up_to", label), source, same_branch=True)
    if line <= 8:
        # Oracle の 8u391 と同時に出る OpenJDK は 8u392。それより後で次の更新 (8u401) より前の版は、修正を含むか分からない
        n = _update(bound)
        if _update(version) <= n + 1:
            return Verdict(AFFECTED, msg("m.up_to_same_time", label, java_label(f"{line}.0.{n + 1}")), source, same_branch=True)
        if _update(version) < n // 10 * 10 + 10:
            return Verdict(UNKNOWN, msg("m.up_to_unclear", label, java_label(version)), source)
    # 17.0.8.1 のような臨時の修正版は、次の定例更新 (17.0.9) の修正を含まない。含むかどうかは個別に確かめる必要がある
    parts, base = re.findall(r"\d+", version), re.findall(r"\d+", bound)
    if line >= 9 and len(parts) > 3 and parts[:3] == (base + ["0", "0"])[:3]:
        return Verdict(UNKNOWN, msg("m.up_to_unclear", label, java_label(version)), source)
    return Verdict(NOT_AFFECTED, msg("m.up_to", label), source, same_branch=True)


def _update(version: str) -> int:
    m = re.match(r"\d+\.\d+\.(\d+)", version)
    return int(m[1]) if m else 0


# ---- 優先度 ----

def prioritize(status: str, cvss: float | None, percentile: float | None, in_kev: bool,
               internet_facing: bool, minor: bool = False) -> str:
    if in_kev:
        return "critical"
    if minor:  # OS の提供元が実害なしと評価している
        return "low"
    if internet_facing and ((cvss or 0) >= 9 or (percentile or 0) >= 0.95):
        return "high"
    if cvss is None or cvss >= 7:  # 未評価を「低」に埋もれさせない
        return "medium"
    return "low"
