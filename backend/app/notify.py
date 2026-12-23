import logging

import httpx

from .config import settings
from .db import pool
from .i18n import t

log = logging.getLogger(__name__)
MAX_LINES = 15


def _escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_message(rows: list[dict]) -> str:
    """Language follows APP_LANGUAGE."""
    lines = [t("slack.title", len(rows))]
    for r in rows[:MAX_LINES]:
        fix = t("slack.fix", r["fixed_version"]) if r["fixed_version"] else ""
        lines.append(f"{t('slack.' + r['priority'])} <{settings.public_url}/vulnerabilities/{r['cve_id']}|{r['cve_id']}> "
                     f"{_escape(r['asset'])} / {_escape(r['product'])} {_escape(r['version'])}{_escape(fix)}"
                     f"{t('slack.due', r['due_date'])}")
    if len(rows) > MAX_LINES:
        lines.append(t("slack.more", len(rows) - MAX_LINES, f"{settings.public_url}/findings"))
    return "\n".join(lines)


def notify_new_findings() -> int:
    """Notify affected "critical" and "high" once. If sending fails, retry next time."""
    if not settings.slack_webhook_url:
        return 0
    with pool.connection() as conn:
        rows = conn.execute(
            """SELECT f.id, f.cve_id, f.priority, f.fixed_version, f.due_date, i.version,
                      a.name AS asset, p.name AS product
               FROM open_findings f JOIN installations i ON i.id = f.installation_id
               JOIN assets a ON a.id = i.asset_id JOIN products p ON p.id = i.product_id
               WHERE f.triage <> 'accepted' AND f.status = 'affected' AND f.priority IN ('critical', 'high')
                 AND (f.notified_priority IS NULL
                      OR (f.priority = 'critical' AND f.notified_priority <> 'critical'))
               ORDER BY f.priority, f.due_date, a.name, f.cve_id""").fetchall()
        if not rows:
            return 0
        httpx.post(settings.slack_webhook_url, json={"text": build_message(rows)}, timeout=15).raise_for_status()
        conn.execute("UPDATE findings SET notified_priority = priority WHERE id = ANY(%s)", ([r["id"] for r in rows],))
    log.info("notified %d findings", len(rows))
    return len(rows)
