"""Versioned idempotent schema migrations runner (SQLite & PostgreSQL compatible)."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy import inspect, text

from app.database.session import Base, engine

logger = logging.getLogger(__name__)

MIGRATIONS = [
    ("001_initial_real_world_schema", "Create production entities and constraints"),
    ("002_auth_sessions_and_audit", "Add DB-backed user_sessions, auth_audit_logs, and account lockout columns"),
]


def _ensure_user_lockout_columns() -> None:
    """Safely add new columns to an existing users table without losing rows."""
    insp = inspect(engine)
    if "users" not in insp.get_table_names():
        return
    cols = {c["name"] for c in insp.get_columns("users")}
    with engine.begin() as conn:
        if "failed_login_attempts" not in cols:
            conn.execute(
                text("ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0")
            )
            logger.info("Migration 002: added users.failed_login_attempts")
        if "locked_until" not in cols:
            col_type = "DATETIME" if engine.dialect.name == "sqlite" else "TIMESTAMP WITH TIME ZONE"
            conn.execute(text(f"ALTER TABLE users ADD COLUMN locked_until {col_type}"))
            logger.info("Migration 002: added users.locked_until")


def run_migrations() -> None:
    """Create missing tables, apply incremental column migrations, and record versions."""
    from app.models import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _ensure_user_lockout_columns()

    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(128) PRIMARY KEY,
                    description VARCHAR(255) NOT NULL,
                    applied_at VARCHAR(64) NOT NULL
                )
                """
            )
        )
        existing = {
            row[0]
            for row in conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
        }
        now = datetime.now(timezone.utc).isoformat()
        for version, desc in MIGRATIONS:
            if version not in existing:
                conn.execute(
                    text(
                        "INSERT INTO schema_migrations (version, description, applied_at) "
                        "VALUES (:v, :d, :a)"
                    ),
                    {"v": version, "d": desc, "a": now},
                )
                logger.info("Applied DB migration %s: %s", version, desc)

    insp = inspect(engine)
    logger.info("Database schema ready (%d tables, dialect=%s).", len(insp.get_table_names()), engine.dialect.name)
