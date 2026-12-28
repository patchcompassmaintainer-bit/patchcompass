"""The CVE List: the CVE Program's own records, read before NVD relays them. Off unless CVE_LIST_SYNC is set.

The list says what each update added and changed, several times an hour, and often more than once between two reads here.
So a read takes every update since the last one, from the list's own log. New records that name an installed product are
stored and judged right away; NVD's record replaces them when it arrives. Updates from before the worker started, and
ones too far back in the log, are not fetched: NVD brings those records as before.
"""

import json
import logging
import re

import httpx
from psycopg.types.json import Jsonb

from ..db import pool
from ..service import lock_writes, recompute
from . import nvd
from .http import client, get

log = logging.getLogger(__name__)
BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
MAX_RECORDS = 300  # A bulk change to old records is left to NVD
LOG_BYTES = 256 * 1024  # The log is tens of megabytes, newest update first: its head holds the last few hours
LOG_LIMIT = 4 * 1024 * 1024
_ID = re.compile(r"CVE-(\d{4})-(\d{4,})")
_ZONE = re.compile(r"(Z|[+-]\d\d:?\d\d)$")
_CVSS = ("cvssV3_1", "cvssV4_0", "cvssV3_0", "cvssV2_0")  # The order NVD's records are read in

_done: str | None = None  # fetchTime of the update already read by this process


def record_url(cve_id: str) -> str | None:
    """Built from the identifier, never taken from the list's own links."""
    m = _ID.fullmatch(cve_id or "")
    return f"{BASE}/{m[1]}/{int(m[2]) // 1000}xxx/{cve_id}.json" if m else None


def sync() -> tuple[int, str]:
    global _done
    with client() as http:
        delta = get(http, f"{BASE}/delta.json").json()
        stamp = delta.get("fetchTime") or ""
        if stamp == _done or (_done and stamp < _done):  # Nothing new, or a stale copy of the file
            return 0, _done
        updates, whole = [delta], True
        if _done:  # The updates published between the last read and this one
            try:
                earlier, whole = missed(http, _done, stamp)
                updates += earlier
            except httpx.HTTPError as e:
                log.warning("cve list: log not read, earlier updates left to NVD: %s", e)
                whole = False
        new = [e.get("cveId") for u in updates for e in u.get("new") or []]
        updated = [e.get("cveId") for u in updates for e in u.get("updated") or []]
        with pool.connection() as conn:
            products = conn.execute(
                "SELECT p.* FROM products p WHERE EXISTS (SELECT 1 FROM installations i WHERE i.product_id = p.id)").fetchall()
            known = {r["cve_id"]: r["nvd_status"] for r in conn.execute(
                "SELECT cve_id, nvd_status FROM vulnerabilities WHERE cve_id = ANY(%s)", (new + updated,))}
        # New ones NVD has not sent yet, and changes to the ones stored from here
        ids = [i for i in dict.fromkeys(new) if known.get(i) is None and record_url(i)]
        ids += [i for i in dict.fromkeys(updated) if i in known and known[i] is None and i not in ids]
        linked = 0
        for cve_id in ids[:MAX_RECORDS] if products else []:
            try:
                record = get(http, record_url(cve_id)).json()
            except httpx.HTTPStatusError as e:  # Listed but not served yet: NVD brings it later
                log.warning("cve list: %s: HTTP %s", cve_id, e.response.status_code)
                continue
            linked += store(record, products)
    _done = stamp
    left = len(ids) - MAX_RECORDS
    notes = [f"{len(updates)} updates"] if len(updates) > 1 else []
    notes += [f"+{left} left to NVD"] if left > 0 and products else []
    notes += [] if whole else ["earlier updates left to NVD"]
    return linked, stamp + (f" ({', '.join(notes)})" if notes else "")


def missed(http: httpx.Client, since: str, upto: str) -> tuple[list[dict], bool]:
    """The updates published after `since` and before `upto`, and whether the log was read back as far as `since`.

    Only the head of the log is asked for, and more of it while that does not reach back far enough.
    """
    size = LOG_BYTES
    while True:
        res = get(http, f"{BASE}/deltaLog.json", headers={"Range": f"bytes=0-{size - 1}", "Accept-Encoding": "identity"})
        entries, ended = _entries(res.content.decode("utf-8", "ignore"))
        whole = ended or any((e.get("fetchTime") or "") <= since for e in entries)
        if whole or size >= LOG_LIMIT:
            return [e for e in entries if since < (e.get("fetchTime") or "") < upto], whole
        size *= 4


def _entries(text: str) -> tuple[list[dict], bool]:
    """The complete entries at the start of a JSON list that may be cut off, and whether the list ended."""
    decoder, entries, at = json.JSONDecoder(), [], text.find("[") + 1
    while at:
        while text[at:at + 1].isspace() or text[at:at + 1] == ",":
            at += 1
        if text[at:at + 1] == "]":
            return entries, True
        try:
            entry, at = decoder.raw_decode(text, at)
        except ValueError:
            break
        if isinstance(entry, dict):
            entries.append(entry)
    return entries, False


def store(record: dict, products: list[dict]) -> int:
    """Saves one record and links it to the products it names. Returns how many products it was linked to."""
    meta = record.get("cveMetadata") or {}
    cve_id = meta.get("cveId") or ""
    if not record_url(cve_id):
        return 0
    row = None if meta.get("state") == "REJECTED" else to_row(record)
    matched = [p["id"] for p in products if row and names(record, row, p)]
    with pool.connection() as conn:
        lock_writes(conn)
        current = conn.execute("SELECT nvd_status FROM vulnerabilities WHERE cve_id = %s", (cve_id,)).fetchone()
        if current and current["nvd_status"] is not None:
            return 0  # NVD's record is there: it is the one kept up to date
        if not current and not matched:
            return 0
        before = [r["product_id"] for r in conn.execute(
            "SELECT product_id FROM product_vulnerabilities WHERE cve_id = %s", (cve_id,))]
        if row is None:
            nvd.reject(conn, [cve_id])
        else:
            conn.execute(nvd.UPSERT, row | {k: Jsonb(row[k]) for k in ("refs", "configurations", "affected")})
            for product_id in matched:
                conn.execute("""INSERT INTO product_vulnerabilities (product_id, cve_id, via) VALUES (%s, %s, 'cve')
                                ON CONFLICT DO NOTHING""", (product_id, cve_id))
            conn.execute("DELETE FROM product_vulnerabilities WHERE cve_id = %s AND via = 'cve' AND NOT product_id = ANY(%s)",
                         (cve_id, matched))  # The record no longer names the product
        for product_id in sorted({*before, *matched}):
            recompute(conn, product_id)
    return len(matched)


def names(record: dict, row: dict, product: dict) -> bool:
    """By the product names the catalog lists, or by a CPE the record's publisher gave."""
    if nvd.mentions({"affected": row["affected"]}, product):
        return True
    criteria = [m.get("criteria") or "" for a in (record.get("containers") or {}).get("cna", {}).get("cpeApplicability") or []
                for node in a.get("nodes") or [] for m in node.get("cpeMatch") or [] if m.get("vulnerable", True)]
    return any(c.startswith(f"cpe:2.3:a:{cpe}:") for c in criteria for cpe in product["cpes"])


def _time(value: str | None) -> str | None:
    """Old records leave the zone out; they are in UTC."""
    return value if not value or _ZONE.search(value) else value + "Z"


def to_row(record: dict) -> dict:
    """The same columns nvd._row makes. nvd_status stays empty, which marks a record NVD has not sent yet."""
    meta, containers = record["cveMetadata"], record.get("containers") or {}
    cna = containers.get("cna") or {}
    found: dict[str, dict] = {}
    for container in [cna, *(containers.get("adp") or [])]:  # The publisher's own score first
        for metric in container.get("metrics") or []:
            for key in _CVSS:
                if isinstance(metric.get(key), dict):
                    found.setdefault(key, metric[key])
    cvss = next((found[k] for k in _CVSS if k in found), {})
    refs = {r["url"]: {"url": r["url"], "tags": r.get("tags", [])} for r in cna.get("references") or []
            if isinstance(r.get("url"), str) and r["url"].startswith(("https://", "http://"))}
    score = cvss.get("baseScore")
    return {
        "cve_id": meta["cveId"], "published": _time(meta.get("datePublished") or meta.get("dateUpdated")),
        "modified": _time(meta.get("dateUpdated") or meta.get("datePublished")), "nvd_status": None,
        "description": next((d.get("value") or "" for d in cna.get("descriptions") or []
                             if (d.get("lang") or "").lower().startswith("en")), ""),
        "cvss_score": score if isinstance(score, (int, float)) and 0 <= score <= 10 else None,
        "cvss_version": cvss.get("version"), "cvss_vector": cvss.get("vectorString"), "refs": list(refs.values()),
        "configurations": [],
        "affected": [{"source": meta.get("assignerShortName") or "", "affectedData": cna.get("affected") or []}],
    }
