"""
Idempotent schema repair — runs before uvicorn starts.

Purpose: bring the live Postgres schema up to what the SQLAlchemy models
currently declare, without requiring an alembic revision for every column.
Uses raw psycopg2 so it cannot itself be blocked by an out-of-sync ORM.

All statements use "ADD COLUMN IF NOT EXISTS" / "CREATE TABLE IF NOT EXISTS"
style so re-running is a no-op. Failures are logged and swallowed so the API
can still boot even if the repair partially succeeds.
"""
from __future__ import annotations

import logging
import os
import re
from urllib.parse import urlparse

log = logging.getLogger("schema_repair")
if not log.handlers:
    logging.basicConfig(level=logging.INFO, format="[schema_repair] %(message)s")


# Every ALTER we know might be missing on older deployments.
# Order doesn't matter — each is independently idempotent.
REPAIR_STATEMENTS = [
    # MFA columns (this was the specific failure on the current deploy)
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN DEFAULT false",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_secret TEXT",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_backup_codes TEXT",
    # RBAC role column, if a very old schema is missing it
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR DEFAULT 'user'",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active BOOLEAN DEFAULT true",
    # Tenant ID support on tables
    "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS tenant_id INTEGER REFERENCES users(id)",
    "ALTER TABLE cases ADD COLUMN IF NOT EXISTS tenant_id INTEGER REFERENCES users(id)",
    "ALTER TABLE case_comments ADD COLUMN IF NOT EXISTS tenant_id INTEGER REFERENCES users(id)",
    "ALTER TABLE activity_logs ADD COLUMN IF NOT EXISTS tenant_id INTEGER",
    "ALTER TABLE api_settings ADD COLUMN IF NOT EXISTS tenant_id INTEGER REFERENCES users(id)",
    "ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS tenant_id INTEGER REFERENCES users(id)",
    "ALTER TABLE soar_playbooks ADD COLUMN IF NOT EXISTS tenant_id INTEGER REFERENCES users(id)",
    "ALTER TABLE soar_action_logs ADD COLUMN IF NOT EXISTS tenant_id INTEGER REFERENCES users(id)",
    "ALTER TABLE mitre_mappings ADD COLUMN IF NOT EXISTS tenant_id INTEGER REFERENCES users(id)",
]


def _parse_url(url: str) -> dict:
    """Convert postgresql://user:pass@host:port/db → connect kwargs."""
    u = urlparse(url)
    return {
        "host":     u.hostname,
        "port":     u.port or 5432,
        "user":     u.username,
        "password": u.password,
        "dbname":   (u.path or "/").lstrip("/") or "postgres",
    }


def run() -> None:
    url = os.getenv("DATABASE_URL")
    if not url:
        log.info("DATABASE_URL not set; skipping schema repair.")
        return
    if not url.startswith(("postgresql://", "postgres://")):
        log.info("DATABASE_URL is not Postgres (got %r); skipping schema repair.", url.split(":", 1)[0])
        return

    try:
        import psycopg2
    except ImportError:
        log.warning("psycopg2 not installed; skipping schema repair.")
        return

    try:
        conn = psycopg2.connect(**_parse_url(url), connect_timeout=8)
        conn.autocommit = True
    except Exception as exc:
        log.warning("could not connect to Postgres: %s — skipping.", exc)
        return

    ok, fail = 0, 0
    try:
        with conn.cursor() as cur:
            for stmt in REPAIR_STATEMENTS:
                try:
                    cur.execute(stmt)
                    ok += 1
                    log.info("OK  %s", _short(stmt))
                except Exception as exc:
                    fail += 1
                    log.warning("FAIL %s → %s", _short(stmt), exc)
    finally:
        conn.close()

    log.info("done: %d ok, %d failed, of %d statements", ok, fail, len(REPAIR_STATEMENTS))


def _short(stmt: str) -> str:
    return re.sub(r"\s+", " ", stmt).strip()[:110]


if __name__ == "__main__":
    run()
