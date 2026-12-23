"""Update plan. For each target candidate, re-match and compare CVEs that go away, remain, or newly apply."""

from datetime import date, timedelta
from functools import cmp_to_key

from . import distro
from .service import judge, load_distro, load_vulns
from .versions import compare, cycle_of, target

URGENT = ("critical", "high")
PRIORITIES = (*URGENT, "medium", "low")
EOL_SOON = timedelta(days=180)


def build(conn, product: str = "", asset: str = "") -> list[dict]:
    installs = conn.execute(
        """SELECT i.id, i.product_id, i.version, i.install_type, a.name AS asset, a.owner, a.environment, a.internet_facing, a.os,
                  o.is_eol AS os_is_eol, o.eol_date AS os_eol_date
           FROM installations i JOIN assets a ON a.id = i.asset_id JOIN products p ON p.id = i.product_id
           LEFT JOIN os_releases o ON o.os = a.os
           WHERE (%s = '' OR p.slug = %s) AND (%s = '' OR a.name = %s) ORDER BY i.id""", (product, product, asset, asset)).fetchall()
    by_product: dict[int, list[dict]] = {}
    for i in installs:
        by_product.setdefault(i["product_id"], []).append(i)
    plans = [plan for pid, items in by_product.items() for plan in _product(conn, pid, items)]
    plans.sort(key=lambda p: ([-p["current"]["by_priority"][k] for k in PRIORITIES], p["asset"]) if p["current"] else ([1], p["asset"]))
    return plans


def _product(conn, product_id: int, installs: list[dict]) -> list[dict]:
    p = conn.execute("SELECT * FROM products WHERE id = %s", (product_id,)).fetchone()
    releases = conn.execute("SELECT cycle, latest, is_eol, eol_date FROM releases WHERE product_id = %s ORDER BY position",
                            (product_id,)).fetchall()
    vulns, os_data, cache = load_vulns(conn, product_id), load_distro(conn, p, installs), {}

    def check(inst: dict, version: str) -> list[dict]:
        key = (version, inst["install_type"], inst["os"], inst["internet_facing"])
        if key not in cache:
            cache[key] = judge(p, vulns, os_data, inst | {"version": version})
        return cache[key]

    return [installation(p, i, releases, check) for i in installs]


def installation(product: dict, inst: dict, releases: list[dict], check) -> dict:
    out = {k: inst[k] for k in ("asset", "owner", "environment", "internet_facing", "os", "version", "install_type")}
    out |= {"product": product["name"], "slug": product["slug"], "current": None, "candidates": [], "recommended": None, "migrate_to": None}
    if not product["nvd_synced_at"]:
        return out | {"action": "pending", "cycle": None, "is_eol": None, "eol_date": None}

    now = check(inst, inst["version"])
    if inst["install_type"] == "distro":
        support = {"cycle": inst["os"] or None, "is_eol": inst["os_is_eol"], "eol_date": inst["os_eol_date"]}
        targets = _package_targets(inst, now, support) if inst["os"] else []
    else:
        scheme = product.get("version_scheme") or ""
        version = target(inst["version"], "upstream", scheme)
        own = cycle_of(version, releases)
        support = {k: own[k] if own else None for k in ("cycle", "is_eol", "eol_date")}
        targets = _release_targets(version, now, own, releases, scheme)
    candidates = [t | _compare(now, check(inst, t["version"])) for t in targets]
    today = date.today()
    best = choose(candidates, today)
    if ends_soon(support, today) and not (best and best["kind"] == "newer"):  # Fix in the current cycle first; plan migration separately
        later = choose([c for c in candidates if c["kind"] == "newer"], today)
        out["migrate_to"] = later and later["version"]
    current = _summary(now)
    out |= support | {"current": current, "candidates": candidates, "action": _action(inst, current, support, best)}
    if out["action"] in ("update", "optional"):
        out["recommended"] = best["version"]
    return out


def _release_targets(version: str, now: list[dict], own: dict | None, releases: list[dict], scheme: str = "") -> list[dict]:
    """Latest of the same cycle and latest of newer supported cycles. Closest versions first."""
    def norm(v: str) -> str:  # Java's latest is written like 8u472-b08
        return target(v, "upstream", scheme) if scheme else v

    targets = [{"version": r["latest"], "kind": "same" if r is own else "newer", "cycle": r["cycle"],
                "is_eol": r["is_eol"], "eol_date": r["eol_date"]}
               for r in releases if r["latest"] and (r is own or not r["is_eol"]) and compare(norm(r["latest"]), version) == 1]
    if not releases:  # For products without release info, the newest fix version used in the verdicts
        fixes = [f["fixed"] for f in now if f["status"] == "affected" and f["fixed"] and compare(f["fixed"], version) == 1]
        if fixes:
            targets = [{"version": max(fixes, key=cmp_to_key(compare)), "kind": "fix", "cycle": None, "is_eol": None, "eol_date": None}]
    return sorted(targets, key=cmp_to_key(lambda a, b: compare(norm(a["version"]), norm(b["version"]))))


def _package_targets(inst: dict, now: list[dict], support: dict) -> list[dict]:
    """Newest fix version published by the OS. Versions needing Ubuntu Pro (esm) are shown separately."""
    order = cmp_to_key(distro.deb_compare if distro.family(inst["os"]) in distro.DEB else distro.rpm_compare)
    fixes = {f["fixed"] for f in now if f["status"] == "affected" and f["fixed"]}
    free = {f for f in fixes if "esm" not in f}
    targets = [(kind, max(group, key=order)) for kind, group in (("package", free), ("package_pro", fixes - free)) if group]
    return [{"version": v, "kind": kind} | support for kind, v in targets]


def _summary(rows: list[dict]) -> dict:
    affected = [r for r in rows if r["status"] == "affected"]
    return {"affected": len(affected), "unknown": len(rows) - len(affected),
            "by_priority": {p: sum(r["priority"] == p for r in affected) for p in PRIORITIES}}


def _compare(now: list[dict], after: list[dict]) -> dict:
    def ids(rows, *statuses):
        return {r["cve"] for r in rows if r["status"] in statuses}

    before, left = ids(now, "affected"), [r for r in after if r["status"] == "affected"]
    left.sort(key=lambda r: PRIORITIES.index(r["priority"]))
    added = len(ids(after, "affected") - ids(now, "affected", "unknown"))
    return _summary(after) | {
        "fixed": len(before - ids(after, "affected", "unknown")),  # Don't count ones that merely became undetermined as "go away"
        "added": added, "left": len(left) - added,
        "remaining": [r["cve"] for r in left[:10]]}


def choose(candidates: list[dict], today: date) -> dict | None:
    """In order of smallest change, the first supported candidate leaving no critical/high. Else the one leaving fewest.

    When moving to a newer cycle, avoid cycles ending soon.
    """
    supported = [c for c in candidates if not c["is_eol"]] or candidates
    lasting = [c for c in supported if c["kind"] != "newer" or not ends_soon(c, today)] or supported

    # Prefer candidates that fix something over ones that fix nothing
    lasting = [c for c in lasting if c["fixed"]] or [c for c in supported if c["fixed"]] or lasting

    def urgent(c):
        return sum(c["by_priority"][p] for p in URGENT)

    return next((c for c in lasting if not urgent(c)), None) or min(lasting, key=lambda c: (urgent(c), c["affected"]), default=None)


def ends_soon(support: dict, today: date) -> bool:
    return bool(support["is_eol"] or (support["eol_date"] and support["eol_date"] <= today + EOL_SOON))


def _action(inst: dict, current: dict, support: dict, best: dict | None) -> str:
    if inst["install_type"] == "distro" and not inst["os"]:
        return "set_os"
    if best and (best["fixed"] or (support["is_eol"] and not best["is_eol"])):
        return "update"
    if current["affected"]:
        return "no_fix"
    if support["is_eol"]:
        return "eol"
    if current["unknown"]:
        return "review"
    return "optional" if best and best["kind"] != "newer" else "ok"
