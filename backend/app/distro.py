"""OS 標準パッケージの判定。DB に触れない純粋関数。

ディストリビューションは旧版に修正を移植するため、本家のバージョンではなく
OS が公表する修正済みパッケージの版と比べる。比較規則は dpkg / rpm に従う。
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


# ---- バージョン比較 ----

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
        if "^" in (x, y):  # ^ は末尾より新しく、他の文字より古い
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


# ---- パッケージ名 ----

def package_names(templates: list[str], version: str) -> list[str]:
    """postgresql-{major} -> postgresql-16、php{minor} -> php8.3"""
    b = branch(upstream_part(version))
    if not b:
        return [t for t in templates if "{" not in t]
    return [t.replace("{major}", str(b[0])).replace("{minor}", f"{b[0]}.{b[1]}") for t in templates]


def package_pattern(templates: list[str]) -> str:
    """カタログ全体のパッケージ名に一致する正規表現。取り込み対象の絞り込みに使う。"""
    parts = {re.escape(t).replace(r"\{major\}", r"\d+").replace(r"\{minor\}", r"\d+\.\d+") for t in templates}
    return "(?:" + "|".join(sorted(parts)) + ")"


# ---- 判定 ----

@dataclass(frozen=True)
class Status:
    """distro_status の1行"""
    os: str
    package: str
    status: str
    fixed_version: str | None = None
    stream: str | None = None
    note: str = ""
    minor: bool = False


# 版の文字列から外部リポジトリと分かるもの
_EXTERNAL = re.compile(r"sury|ppa|pgdg|nodesource|\.ngx|\.remi|maria~|\drl\d|~bpo\d"
                       r"|~(?:focal|jammy|noble|resolute|bookworm|trixie)\d*(?![a-z])", re.I)


def evaluate(version: str, os: str, packages: list[str], stream_mode: str, rows: list[Status],
             known: set[tuple], recent: bool = False) -> tuple[Verdict, bool]:
    """戻り値は (判定, OS 側が影響軽微としているか)。

    rows は対象 CVE の情報。known は全 CVE を通じて OS が配布していると確認できた系列と版の集合で、
    known_streams() で作る。外部リポジトリのパッケージを OS の情報で「影響なし」と誤らないために使う。
    """
    name = LABEL[family(os)]
    fallbacks = [os, os.replace(family(os), "rhel")] if family(os) in ("almalinux", "rocky") else [os]
    package = next((p for p in packages if any(k[0] in fallbacks and k[1] == p for k in known)), None)
    if not package:
        return Verdict(UNKNOWN, msg("d.not_package", name), name), False

    if _EXTERNAL.search(version):
        return Verdict(UNKNOWN, msg("d.external", name), name), False

    module, stream = ".module" in version, _stream(version, stream_mode)
    # OS が同じ系列を配布しているなら OS のパッケージとみなし、系列をまたぐ更新 (rebase) も版の大小で比べる。
    # モジュールは複数の系列が並ぶため、常に同じ系列とだけ比べる。
    shipped = not module and any((o, package, False, stream) in known for o in fallbacks)

    upstream = upstream_part(version)
    versions = {k[3] for k in known if k[0] in fallbacks and k[1:3] == (package, "version")}
    epochs = {k[3] for k in known if k[0] in fallbacks and k[1:3] == (package, "epoch")}
    if epochs and _epoch(version)[0] > max(epochs):
        # epoch は版より先に比べるため、外部の古い版でも OS の修正版より新しいと判定されてしまう
        return Verdict(UNKNOWN, msg("d.unconfirmed", name), name), False
    # 使用中の系列で、OS が配布したと確認できる範囲の版か
    confirmed = shipped and any(_stream(v, stream_mode) == stream and deb_compare(upstream, v) <= 0 for v in versions)

    unmatched = False
    for key in fallbacks:  # 互換 OS は自身の修正情報を優先し、無ければ RHEL の情報を使う
        source = LABEL[family(key)]
        mine = [r for r in rows if r.os == key and r.package == package]
        fixes = [r for r in mine if r.status == "fixed" and (".module" in r.fixed_version) == module]
        usable = fixes if shipped else [r for r in fixes if _stream(r.fixed_version, stream_mode) == stream]
        if usable:
            verdict = _compare_fix(version, os, usable, source, foreign=key != os)
            if verdict.status == NOT_AFFECTED and not module and not confirmed \
                    and all(deb_compare(upstream, upstream_part(r.fixed_version)) > 0 for r in usable):
                # 同じ系列でも、OS の修正は OS の版にしか入っていない。例: 外部の 8.3.10 は、8.3.6 に移植された修正を含まない
                return Verdict(UNKNOWN, msg("d.unconfirmed", name), name), False
            return verdict, False
        unmatched |= any(r.status == "fixed" for r in mine)
        states = [r for r in mine if r.status != "fixed"
                  and (_stream(r.stream, stream_mode) == stream if module and r.stream else not module and not r.stream)]
        if states:
            # 複数あるときは影響ありを優先する
            r = min(states, key=lambda s: ["affected", "unknown", "not_affected"].index(s.status))
            if r.status == "not_affected" and not module and not confirmed:
                # OS の「影響なし」は OS の版についての評価で、外部リポジトリの新しい系列には当てはまらない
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
        # Ubuntu はパッケージごとに影響を受ける CVE をすべて列挙する。公開直後は未評価の可能性があるため除く
        return Verdict(NOT_AFFECTED, msg("d.ubuntu_unlisted"), name), False
    return Verdict(UNKNOWN, msg("d.no_data", name), name), False


def known_streams(rows, stream_mode: str) -> set[tuple]:
    """(os, package, fixed_version) の列から evaluate の known を作る。"""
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
    """本家の範囲では対象外でも、OS がその版を名指しで影響ありとしていれば OS を信じる。"""
    if upstream.status != NOT_AFFECTED and upstream.reason != UNASSESSED:
        return os_verdict
    if os_verdict.status != AFFECTED:
        return upstream if upstream.status == NOT_AFFECTED else os_verdict

    if ".module" in version and upstream.reason in (OTHER_PRODUCT.reason, UNASSESSED):
        return os_verdict  # 本家に情報がなく、OS が同じモジュールの系列に修正を出している

    def line(v: str):
        # 本家が自製品の範囲を示しているなら、別の minor での修正は新しい版への一括更新にすぎないことがある。
        # 示していない (同梱部品の脆弱性など) なら、18.13 と 18.20 のような同じリリース系列の修正を信じる。
        v = upstream_part(v)
        silent = upstream.reason in (OTHER_PRODUCT.reason, UNASSESSED)
        cycle = cycle_of(v, releases) if silent else None
        return cycle["cycle"] if cycle else branch(v)

    fixes = os_verdict.fixes or ((os_verdict.fixed_version,) if os_verdict.fixed_version else ())
    if fixes and not any(line(f) == line(version) for f in fixes):
        return upstream  # 新しい系列で入り込み、そこで直った脆弱性。使用中の系列には無い
    return os_verdict


UNASSESSED = msg("m.unassessed")


def _without_build(version: str) -> str:
    """2.4.37-39.module+el8.4.0+12865+a7065a39.1 -> 2.4.37-39.1"""
    return re.sub(r"\.alma(\.\d+)?$", "", re.sub(r"\.module[+_]el[\w.]+\+\d+\+[0-9a-f]+", "", version))


def _compare_fix(version: str, os: str, rows: list[Status], source: str, foreign: bool = False) -> Verdict:
    base = deb_compare if family(os) in DEB else rpm_compare

    def compare(a: str, b: str) -> int:
        # モジュールのビルド番号は OS ごとに別なので、互換 OS の情報を借りるときは比べない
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
