"""Reading app dependencies (package-lock.json / CycloneDX / SPDX / requirements.txt).

Components are identified by purl (with version). No external network access.
"""

import json
import re
from urllib.parse import quote, unquote

from .i18n import msg

MAX_COMPONENTS = 10_000
LIMITS = {"name": 300, "version": 100}  # characters
TEXT = re.compile(r"[^\x00-\x1f\x7f]*")
# purl types and OSV ecosystem names
ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "cargo": "crates.io", "gem": "RubyGems",
              "nuget": "NuGet", "composer": "Packagist", "hex": "Hex", "pub": "Pub"}
MSG = {k: msg(f"sbom.{k}") for k in ("json", "format", "npm_v1", "empty", "encoding")} | {"too_many": msg("sbom.too_many", MAX_COMPONENTS)}


def purl_of(type_: str, name: str, version: str) -> tuple[str, str]:
    """(purl with version, purl without). name in OSV form (npm @scope/name, Maven group:artifact)."""
    parts = name.replace(":", "/").split("/") if type_ == "maven" else name.split("/")
    package = f"pkg:{type_}/" + "/".join(quote(p, safe="") for p in parts)
    return with_version(package, version), package


def with_version(package: str, version: str) -> str:
    return f"{package}@{quote(version, safe='.-_~')}"


def parse_purl(purl: str) -> dict | None:
    """Turn pkg:type/namespace/name@version?qualifiers#subpath into a component. ecosystem '' if not matchable."""
    m = re.fullmatch(r"pkg:/*([a-zA-Z][a-zA-Z0-9.+-]*)/([^?#]+)(?:\?[^#]*)?(?:#.*)?", purl.strip())
    if not m:
        return None
    path, _, version = m[2].rpartition("@")
    if not path or "/" in version or not version:
        return None
    type_, segments, version = m[1].lower(), [unquote(s) for s in path.split("/") if s], unquote(version)
    if not segments:
        return None
    if type_ == "maven" and len(segments) >= 2:
        name = f"{'.'.join(segments[:-1]) if len(segments) > 2 else segments[0]}:{segments[-1]}"
    elif type_ == "pypi":
        name = re.sub(r"[-_.]+", "-", segments[-1].lower())
    else:
        name = "/".join(segments)
    full, package = purl_of(type_, name, version)
    return {"purl": full, "package": package, "ecosystem": ECOSYSTEMS.get(type_, ""), "name": name, "version": version}


def component(type_: str, name: str, version: str, direct: bool | None) -> dict:
    full, package = purl_of(type_, name, version)
    return {"purl": full, "package": package, "ecosystem": ECOSYSTEMS[type_], "name": name, "version": version, "direct": direct}


def parse(content: bytes, filename: str = "") -> tuple[str, list[dict], int, list[str]]:
    """(format, components, skipped count, errors). If any error, the caller doesn't register."""
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return "", [], 0, [MSG["encoding"]]
    if not text.lstrip().startswith(("{", "[")):
        if filename.lower().endswith(".txt") or re.search(r"^[A-Za-z0-9][A-Za-z0-9._-]*\s*==", text, re.M):
            return finish("requirements.txt", *_requirements(text))
        return "", [], 0, [MSG["format"]]
    try:
        data = json.loads(text)
    except ValueError:
        return "", [], 0, [MSG["json"]]
    if not isinstance(data, dict):
        return "", [], 0, [MSG["format"]]
    if "lockfileVersion" in data:
        if not isinstance(data.get("packages"), dict):
            return "", [], 0, [MSG["npm_v1"]]
        return finish("package-lock.json", *_npm(data))
    if data.get("bomFormat") == "CycloneDX":
        return finish("CycloneDX", *_cyclonedx(data))
    if str(data.get("spdxVersion", "")).startswith("SPDX-"):
        return finish("SPDX", *_spdx(data))
    return "", [], 0, [MSG["format"]]


def finish(fmt: str, items: list[dict], skipped: int) -> tuple[str, list[dict], int, list[str]]:
    """Merge identical purls; direct if any of them is a direct dependency."""
    merged: dict[str, dict] = {}
    for c in items:
        if (old := merged.get(c["purl"])) is None:
            merged[c["purl"]] = c
        elif c["direct"] is not None:
            old["direct"] = bool(old["direct"]) or c["direct"]
    errors = []
    for c in merged.values():
        for key, limit in LIMITS.items():
            if not TEXT.fullmatch(c[key]):
                errors.append(msg("sbom.control", c["name"][:100]))
            elif len(c[key]) > limit:
                errors.append(msg("sbom.long", c["name"][:100], key, limit))
    if len(merged) > MAX_COMPONENTS:
        errors.insert(0, MSG["too_many"])
    if not merged and not errors:
        errors.append(MSG["empty"])
    return fmt, list(merged.values()), skipped, errors


def _npm(data: dict) -> tuple[list[dict], int]:
    packages = {k: v for k, v in data["packages"].items() if isinstance(v, dict)}
    direct = set()  # Used directly by the root and workspaces
    for path, meta in packages.items():
        if "node_modules/" not in path:
            for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                if isinstance(meta.get(key), dict):
                    direct |= set(meta[key])
    items, skipped = [], 0
    for path, meta in packages.items():
        if "node_modules/" not in path or meta.get("link"):
            continue
        alias = path.rsplit("node_modules/", 1)[1]
        name, version = meta.get("name") or alias, meta.get("version")
        if not isinstance(name, str) or not isinstance(version, str) or not version:
            skipped += 1
            continue
        items.append(component("npm", name, version, path.count("node_modules/") == 1 and alias in direct))
    return items, skipped


def _cyclonedx(data: dict) -> tuple[list[dict], int]:
    def walk(nodes):
        for c in nodes if isinstance(nodes, list) else []:
            if isinstance(c, dict):
                yield c
                yield from walk(c.get("components"))

    root = ((data.get("metadata") or {}).get("component") or {}).get("bom-ref")
    deps = {d.get("ref"): d.get("dependsOn") or [] for d in data.get("dependencies") or [] if isinstance(d, dict)}
    direct = set(deps[root]) if root in deps else None
    items, skipped = [], 0
    for c in walk(data.get("components")):
        parsed = parse_purl(c["purl"]) if isinstance(c.get("purl"), str) else None
        if not parsed:
            skipped += 1
            continue
        items.append(parsed | {"direct": None if direct is None else c.get("bom-ref") in direct})
    return items, skipped


def _spdx(data: dict) -> tuple[list[dict], int]:
    rels = [r for r in data.get("relationships") or [] if isinstance(r, dict)]
    roots = set(data.get("documentDescribes") or []) | {
        r.get("relatedSpdxElement") for r in rels if r.get("relationshipType") == "DESCRIBES"}
    direct = {r.get("relatedSpdxElement") for r in rels if r.get("relationshipType") == "DEPENDS_ON" and r.get("spdxElementId") in roots}
    direct |= {r.get("spdxElementId") for r in rels
               if r.get("relationshipType") == "DEPENDENCY_OF" and r.get("relatedSpdxElement") in roots}
    known = bool(direct)  # Without dependency info, we can't tell if it's direct
    items, skipped = [], 0
    for p in data.get("packages") or []:
        if not isinstance(p, dict) or p.get("SPDXID") in roots:
            continue
        refs = [r.get("referenceLocator") for r in p.get("externalRefs") or []
                if isinstance(r, dict) and r.get("referenceType") == "purl" and isinstance(r.get("referenceLocator"), str)]
        parsed = parse_purl(refs[0]) if refs else None
        if not parsed:
            skipped += 1
            continue
        items.append(parsed | {"direct": p.get("SPDXID") in direct if known else None})
    return items, skipped


def _requirements(text: str) -> tuple[list[dict], int]:
    """Read only name==version lines. Range lines are skipped since the installed version is unknown."""
    items, skipped = [], 0
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():  # Join continuation lines even with Windows line endings (CRLF)
        line = re.sub(r"(^|\s)#.*", "", line).split(";")[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.!+_-]+)(?:\s+--hash=\S+)*", line)
        if not m:
            skipped += 1
            continue
        items.append(component("pypi", re.sub(r"[-_.]+", "-", m[1].lower()), m[2], True))
    return items, skipped
