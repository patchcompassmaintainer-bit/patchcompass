"""Settings from environment variables. Don't put cloud- or organization-specific values here."""

import os
from dataclasses import dataclass, field


def _int(name: str, default: int) -> int:
    return int(os.getenv(name) or default)


_AUTH_MODE = os.getenv("AUTH_MODE", "local")


@dataclass(frozen=True)
class Settings:
    database_url: str = os.getenv("DATABASE_URL", "postgresql://patchcompass:patchcompass@db:5432/patchcompass")
    api_token: str = os.getenv("API_TOKEN", "")
    ingest_secret: str = os.getenv("INGEST_SECRET", "")
    nvd_api_key: str = os.getenv("NVD_API_KEY", "")
    # Read the CVE List too, for new CVEs before NVD relays them (off unless 1, true, on or yes)
    cve_list_sync: bool = os.getenv("CVE_LIST_SYNC", "").strip().lower() in ("1", "true", "on", "yes")
    slack_webhook_url: str = os.getenv("SLACK_WEBHOOK_URL", "")
    public_url: str = os.getenv("PUBLIC_URL", "http://localhost:3000").rstrip("/")
    catalog_dir: str = os.getenv("CATALOG_DIR", "catalog")
    # How the web signs people in: local (members with an ID and password) or iap
    auth_mode: str = _AUTH_MODE
    # First administrator, created only while no member exists. local: INITIAL_ADMIN_ID / INITIAL_ADMIN_PASSWORD, iap: ADMIN_EMAIL
    initial_admin: str = os.getenv("ADMIN_EMAIL", "") if _AUTH_MODE == "iap" else os.getenv("INITIAL_ADMIN_ID", "admin")
    initial_password: str = os.getenv("INITIAL_ADMIN_PASSWORD", "")
    # Public demo: a viewer anyone may sign in as. Its password is shown on the sign-in page, and cannot be changed in the app
    demo_account: str = os.getenv("DEMO_ACCOUNT", "").strip()
    demo_password: str = os.getenv("DEMO_PASSWORD", "")
    # MCP over HTTP (python -m app.mcp_server --http). The token every request must carry; it may be empty only on a public demo
    mcp_token: str = os.getenv("MCP_TOKEN", "").strip()
    # Password of the read-only database role the HTTP server connects as. The api creates the role at startup when this is set
    mcp_db_password: str = os.getenv("MCP_DB_PASSWORD", "")
    # Requests one address may make per minute (0 = no limit). Ten times as many per hour, four times as many from everyone
    mcp_rate_limit: int = _int("MCP_RATE_LIMIT_PER_MINUTE", 0)
    # Host names clients may use, separated by commas (empty = any)
    mcp_allowed_hosts: str = os.getenv("MCP_ALLOWED_HOSTS", "")
    # Proxies in front that append the client's address to X-Forwarded-For. The same setting as the web's
    trusted_proxy_hops: int = _int("TRUSTED_PROXY_HOPS", 0)
    sla_days: dict = field(
        default_factory=lambda: {
            "critical": _int("SLA_CRITICAL_DAYS", 3),
            "high": _int("SLA_HIGH_DAYS", 7),
            "medium": _int("SLA_MEDIUM_DAYS", 30),
            "low": None,
        }
    )


settings = Settings()
