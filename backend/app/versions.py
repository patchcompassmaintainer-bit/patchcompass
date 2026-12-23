"""Version comparison for middleware.

Handles non-semver too (OpenSSL 1.1.1k, OpenSSH 9.3p1, Tomcat 9.0.0.M1, etc.).
Unparsable strings return None; callers mark them "Undetermined". Never compare by guessing.
"""

import re

_PRERELEASE = {"dev": 0, "snapshot": 0, "ea": 1, "alpha": 1, "a": 1, "beta": 2, "b": 2,
               "milestone": 3, "m": 3, "pre": 4, "preview": 4, "rc": 5, "cr": 5}
_AMBIGUOUS = {"a", "b", "m"}  # 1.0.2a is a patch, 3.13.0a1 a prerelease
_VALID = re.compile(r"v?\d[0-9a-z]*(?:[._+~-][0-9a-z]+)*", re.I)  # Optional separators make matching time exponential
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
    """major.minor, for checking the same maintenance line."""
    m = re.match(r"v?(\d+)(?:\.(\d+))?", version.strip().lower())
    return (int(m[1]), int(m[2] or 0)) if m else None


def clean_upstream(version: str) -> str:
    """Strips vendor suffixes from upstream versions. 8.0.36-1.el9 -> 8.0.36; 9.0.0-M1 kept"""
    v = version.strip()
    return _SUFFIX.sub("", re.sub(r"^\d+:", "", v), count=1) or v


def upstream_part(package_version: str) -> str:
    """1:1.24.0-2ubuntu7.5 -> 1.24.0 (drops epoch and distro revision)"""
    v = re.sub(r"^\d+:", "", package_version.strip())
    return re.split(r"[-~+]", v, maxsplit=1)[0]


JAVA_SCHEMES = {"java", "openjdk"}  # java is Oracle Java SE, openjdk is OpenJDK; same version format


def target(version: str, install_type: str = "upstream", scheme: str = "") -> str:
    """Version used for matching: OS package drops epoch/revision, upstream drops vendor suffix."""
    if scheme in JAVA_SCHEMES:
        return java(upstream_part(version) if install_type == "distro" else version)
    return upstream_part(version) if install_type == "distro" else clean_upstream(version)


_JAVA = re.compile(r"(?:jdk|jre|openjdk)?-?(?:1\.(?=[5-8]\.0))?(\d+)(?:u(\d+)|((?:\.\d+)*)(?:_(\d+))?)", re.I)


def java(version: str) -> str:
    """Normalizes Java versions to 8.0.392 / 17.0.9. Returns as-is if unreadable.

    Accepts 8u392, 1.8.0_392, 1.8.0.392.b08 (RHEL), jdk8u392-b08, 17.0.9+9, 21.0.1+12-LTS, jdk-17.0.9
    and 17.0.9.0.9 (RHEL; the 5th part is the build number).
    """
    v = version.strip()
    m = _JAVA.match(v)
    if not m or int(m[1]) < 5:  # Old versions like 1.4.2, and "0", are compared as-is
        return v
    parts = [m[1], *(m[3] or "").split(".")[1:]]
    if int(m[1]) <= 8:  # 8u392 is the 392nd update of 8
        update = m[2] or m[4] or (parts[2] if len(parts) > 2 else None)
        out = f"{m[1]}.0.{int(update)}" if update else f"{m[1]}.0"
    else:
        out = ".".join(parts[:4])
    return out + "-ea" if re.search(r"[-+]ea\b", v, re.I) else out


def java_label(version: str) -> str:
    """8.0.391 -> 8u391 (Oracle and OpenJDK notation)"""
    m = re.fullmatch(r"([5-8])\.0\.(\d+)", version)
    return f"{m[1]}u{m[2]}" if m else version


def cycle_of(version: str, releases: list[dict]) -> dict | None:
    """Release line the version belongs to (longest match)."""
    v = version.split(":")[-1].removeprefix("v")
    found = [r for r in releases if v.startswith(r["cycle"]) and not v[len(r["cycle"]):][:1].isdigit()]
    return max(found, key=lambda r: len(r["cycle"]), default=None)
