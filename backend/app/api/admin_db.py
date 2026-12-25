"""Admin database diagnostics endpoint (real engine, migrations & live table row counts)."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends
from sqlalchemy import inspect, text

from app.core.config import settings
from app.core.security import require_admin
from app.database.session import engine, get_db
from app.models.models import User
from app.services.retention_service import prune_expired_records
from sqlalchemy.orm import Session

router = APIRouter(prefix="/api/admin/db", tags=["Database Admin"])


@router.get("/status")
def database_status(_admin: User = Depends(require_admin)) -> dict:
    insp = inspect(engine)
    table_names = sorted(insp.get_table_names())
    tables = []
    with engine.connect() as conn:
        for name in table_names:
            count = conn.execute(text(f'SELECT COUNT(*) FROM "{name}"')).scalar() or 0
            tables.append({"table": name, "row_count": int(count)})

        migrations = []
        if "schema_migrations" in table_names:
            rows = conn.execute(
                text("SELECT version, description, applied_at FROM schema_migrations ORDER BY version ASC")
            ).fetchall()
            migrations = [
                {"version": r[0], "description": r[1], "applied_at": r[2]} for r in rows
            ]

    db_size_kb = None
    if engine.dialect.name == "sqlite" and settings.DATABASE_URL.startswith("sqlite:///"):
        db_path = Path(settings.DATABASE_URL.replace("sqlite:///", "", 1))
        if db_path.exists():
            db_size_kb = round(db_path.stat().st_size / 1024, 1)

    return {
        "dialect": engine.dialect.name,
        "password_hash_algorithm": "Argon2id (legacy bcrypt auto-upgrade)",
        "database_size_kb": db_size_kb,
        "table_count": len(table_names),
        "tables": tables,
        "migrations": migrations,
    }


@router.post("/prune")
def run_retention_prune(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> dict:
    return prune_expired_records(db)
