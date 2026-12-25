"""Centralized database connection exports and live connectivity health check."""

from __future__ import annotations

import logging
import time
from typing import Any, Dict

from sqlalchemy import inspect, text
from sqlalchemy.exc import SQLAlchemyError

from app.database.session import SessionLocal, engine, get_db

logger = logging.getLogger(__name__)


def check_database_connection() -> Dict[str, Any]:
    """Execute a live SELECT 1 ping against the configured database.

    Never exposes connection URLs, passwords, or internal stack traces.
    """
    start = time.perf_counter()
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            tables = inspect(conn).get_table_names()
            alembic_rev = None
            if "alembic_version" in tables:
                row = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).fetchone()
                alembic_rev = row[0] if row else None
        return {
            "connected": True,
            "status": "connected",
            "dialect": engine.dialect.name,
            "latency_ms": latency_ms,
            "table_count": len(tables),
            "alembic_revision": alembic_rev,
        }
    except SQLAlchemyError:
        logger.exception("Database health check failed.")
        return {
            "connected": False,
            "status": "error",
            "dialect": engine.dialect.name,
            "latency_ms": None,
            "table_count": None,
            "alembic_revision": None,
        }


__all__ = ["engine", "SessionLocal", "get_db", "check_database_connection"]
