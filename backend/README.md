# AI Sentinel — Backend Foundation

FastAPI + SQLAlchemy 2.0 + Alembic + Structured JSON Logging backend foundation.

## Health Endpoints
- `GET /api/health` — Application status, version, environment, live database status (`connected`/`error`), monitoring status, ML model status, and active WebSocket clients (`503` if database is unreachable).
- `GET /api/health/database` — Direct `SELECT 1` database ping returning dialect, latency (`latency_ms`), table count, and current Alembic revision (`503` on failure).

## Alembic Migrations

Run all commands from `backend/`:

```zsh
# Check current revision
.venv/bin/alembic current

# Check migration history
.venv/bin/alembic history

# Generate a new migration after editing SQLAlchemy models
.venv/bin/alembic revision --autogenerate -m "describe_change"

# Apply all pending migrations
.venv/bin/alembic upgrade head

# Roll back the last migration
.venv/bin/alembic downgrade -1

# Stamp an existing database without recreating tables
.venv/bin/alembic stamp head
```

## PostgreSQL Migration Path
Update `DATABASE_URL` in `backend/.env` to a PostgreSQL URL (e.g. `postgresql+psycopg://user:password@host:5432/ai_sentinel`), install the driver (`pip install psycopg[binary]`), and run `.venv/bin/alembic upgrade head`.

## Automated Tests
```zsh
cd backend
.venv/bin/python -m unittest discover -s tests -v
```

Requires `ADMIN_PASSWORD` in `backend/.env` or the shell environment (no hardcoded password fallback).
