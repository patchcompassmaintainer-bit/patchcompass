"""ミドルウェアのバージョン比較。

semver 以外 (OpenSSL 1.1.1k, OpenSSH 9.3p1, Tomcat 9.0.0.M1 など) も扱う。
解釈できない文字列は None を返し、呼び出し側で「判定不能」にする。推測で比較しない。
"""

import re

_PRERELEASE = {"dev": 0, "snapshot": 0, "ea": 1, "alpha": 1, "a": 1, "beta": 2, "b": 2,
               "milestone": 3, "m": 3, "pre": 4, "preview": 4, "rc": 5, "cr": 5}
_AMBIGUOUS = {"a", "b", "m"}  # 1.0.2a はパッチ、3.13.0a1 はプレリリース
_VALID = re.compile(r"v?\d[0-9a-z]*(?:[._+~-][0-9a-z]+)*", re.I)  # 区切りを省略可にすると、照合時間が指数的に増える
_SUFFIX = re.compile(r"[-~+](?!(?:rc|cr|alpha|beta|ea|pre|preview|dev|snapshot|milestone|[abm])(?:[^a-z]|$)).*", re.I)
_HASH = re.compile(r"[0-9a-f]{12,40}", re.I)
_END = (0, 0, "")


def parse(version: str | None) -> list | None:
    v = (version or "").strip().lower()
    if not v or len(v) > 64 or not _VALID.fullmatch(v) or _HASH.fullmatch(v):
        return None
    tokens = re.findall(r"\d+|[a-z]+", v.removeprefix("v"))
    key = []
    for i, tok in enumerate(tokens):
        if tok.isdigit():
            key.append((2, int(tok), "") if int(tok) else _END)
            continue
        next_is_num = i + 1 < len(tokens) and tokens[i + 1].isdigit()
        if tok in _PRERELEASE and (tok not in _AMBIGUOUS or next_is_num):
            key.append((-1, _PRERELEASE[tok], ""))
        else:
            key.append((1, 0, tok))
    return key


def compare(a: str, b: str) -> int | None:
    ka, kb = parse(a), parse(b)
    if ka is None or kb is None:
        return None
    n = max(len(ka), len(kb))
    ka += [_END] * (n - len(ka))
    kb += [_END] * (n - len(kb))
    return (ka > kb) - (ka < kb)


def branch(version: str) -> tuple | None:
    """同じ保守系列かを見るための major.minor。"""
    m = re.match(r"v?(\d+)(?:\.(\d+))?", version.strip().lower())
    return (int(m[1]), int(m[2] or 0)) if m else None


def clean_upstream(version: str) -> str:
    """公式版の版に付く、配布元の接尾辞を除く。8.0.36-1.el9 -> 8.0.36、9.0.0-M1 はそのまま"""
    v = version.strip()
    return _SUFFIX.sub("", re.sub(r"^\d+:", "", v), count=1) or v


def upstream_part(package_version: str) -> str:
    """1:1.24.0-2ubuntu7.5 -> 1.24.0 (epoch とディストリのリビジョンを除く)"""
    v = re.sub(r"^\d+:", "", package_version.strip())
    return re.split(r"[-~+]", v, maxsplit=1)[0]


JAVA_SCHEMES = {"java", "openjdk"}  # java は Oracle Java SE、openjdk は OpenJDK。版の書き方は同じ


def target(version: str, install_type: str = "upstream", scheme: str = "") -> str:
    """照合に使う版。OS 標準版は epoch とリビジョンを、公式版は配布元の接尾辞を除く。"""
    if scheme in JAVA_SCHEMES:
        return java(upstream_part(version) if install_type == "distro" else version)
    return upstream_part(version) if install_type == "distro" else clean_upstream(version)


_JAVA = re.compile(r"(?:jdk|jre|openjdk)?-?(?:1\.(?=[5-8]\.0))?(\d+)(?:u(\d+)|((?:\.\d+)*)(?:_(\d+))?)", re.I)


def java(version: str) -> str:
    """Java の版を 8.0.392 / 17.0.9 の形にそろえる。読めなければそのまま返す。

    8u392、1.8.0_392、1.8.0.392.b08 (RHEL)、jdk8u392-b08、17.0.9+9、21.0.1+12-LTS、jdk-17.0.9、
    17.0.9.0.9 (RHEL。5番目はビルド番号) を受け付ける。
    """
    v = version.strip()
    m = _JAVA.match(v)
    if not m or int(m[1]) < 5:  # 1.4.2 などの旧い版と「0」は、そのまま比べる
        return v
    parts = [m[1], *(m[3] or "").split(".")[1:]]
    if int(m[1]) <= 8:  # 8u392 は 8 系の 392 番目の更新
        update = m[2] or m[4] or (parts[2] if len(parts) > 2 else None)
        out = f"{m[1]}.0.{int(update)}" if update else f"{m[1]}.0"
    else:
        out = ".".join(parts[:4])
    return out + "-ea" if re.search(r"[-+]ea\b", v, re.I) else out


def java_label(version: str) -> str:
    """8.0.391 -> 8u391 (Oracle と OpenJDK の表記)"""
    m = re.fullmatch(r"([5-8])\.0\.(\d+)", version)
    return f"{m[1]}u{m[2]}" if m else version


def cycle_of(version: str, releases: list[dict]) -> dict | None:
    """版が属するリリース系列 (最長一致)。"""
    v = version.split(":")[-1].removeprefix("v")
    found = [r for r in releases if v.startswith(r["cycle"]) and not v[len(r["cycle"]):][:1].isdigit()]
    return max(found, key=lambda r: len(r["cycle"]), default=None)
