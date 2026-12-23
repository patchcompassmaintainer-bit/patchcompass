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
    sla_days: dict = field(
        default_factory=lambda: {
            "critical": _int("SLA_CRITICAL_DAYS", 3),
            "high": _int("SLA_HIGH_DAYS", 7),
            "medium": _int("SLA_MEDIUM_DAYS", 30),
            "low": None,
        }
    )


settings = Settings()
