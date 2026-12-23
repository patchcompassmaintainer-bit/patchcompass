from pathlib import Path

import yaml

from .config import settings
from .db import pool
from .i18n import t

DEFAULTS = {"eol_slug": None, "cpes": [], "cna_products": [], "cna_sources": [], "keyword": None, "deb_packages": [], "rpm_packages": [],
            "stream": "minor", "version_scheme": ""}
_NVD = ("cpes", "cna_products", "cna_sources", "keyword")  # Fields whose change triggers a full NVD refetch
_COLS = ("slug", "name", *DEFAULTS)
_UPSERT = f"""
INSERT INTO products ({", ".join(_COLS)}) VALUES ({", ".join(f"%({c})s" for c in _COLS)})
ON CONFLICT (slug) DO UPDATE SET
  {", ".join(f"{c} = EXCLUDED.{c}" for c in _COLS[1:])},
  origin = 'catalog',
  nvd_synced_at = CASE WHEN ({", ".join(f"products.{c}" for c in _NVD)})
      IS DISTINCT FROM ({", ".join(f"EXCLUDED.{c}" for c in _NVD)}) THEN NULL ELSE products.nvd_synced_at END
"""


def load_catalog() -> None:
    files = sorted(Path(settings.catalog_dir).glob("*.y*ml"))
    if not files:
        raise RuntimeError(t("src.catalog", settings.catalog_dir))
    with pool.connection() as conn:
        before = _sources(conn)
        for path in files:
            for item in yaml.safe_load(path.read_text()) or []:
                conn.execute(_UPSERT, DEFAULTS | item)
        if before and before != _sources(conn):  # Fetch fix data and support dates for added products without waiting for the next cycle
            conn.execute("DELETE FROM distro_fetches")
            conn.execute("INSERT INTO sync_requests DEFAULT VALUES")


def _sources(conn) -> list[dict]:
    return conn.execute("SELECT slug, eol_slug, deb_packages, rpm_packages FROM products ORDER BY slug").fetchall()
