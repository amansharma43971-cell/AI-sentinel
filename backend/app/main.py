"""FastAPI entrypoint for AI Sentinel (strict zero-demo real-world platform)."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.api import (
    admin_db,
    auth,
    dashboard,
    detection,
    health,
    model,
    monitoring,
    notifications,
    reports,
    settings as settings_api,
    threats,
    ws,
)
from app.core.config import settings
from app.core.logging import configure_logging
from app.core.middleware import AuthRateLimitMiddleware, SecurityHeadersMiddleware
from app.core.security import hash_password
from app.core.ws_manager import ws_manager
from app.database.migrations import run_migrations
from app.database.session import SessionLocal
from app.ml.pipeline import ml_pipeline
from app.models.models import MLModel, User
from app.monitoring.monitor import monitor_service
from app.services.retention_service import prune_expired_records

configure_logging()
logger = logging.getLogger(__name__)


def _startup_bootstrap() -> None:
    db = SessionLocal()
    try:
        if db.query(User).count() == 0 and settings.ADMIN_PASSWORD and not settings.ADMIN_PASSWORD.startswith("CHANGE_ME"):
            db.add(
                User(
                    username=settings.ADMIN_USERNAME,
                    email=settings.ADMIN_EMAIL,
                    full_name="Lead Administrator",
                    password_hash=hash_password(settings.ADMIN_PASSWORD),
                    role="admin",
                    is_active=True,
                )
            )
            db.commit()
            logger.info("Bootstrapped admin user '%s' from environment configuration.", settings.ADMIN_USERNAME)
        elif db.query(User).count() == 0:
            logger.info("No users exist yet. Register the first admin account via /api/auth/register or the UI.")

        active = (
            db.query(MLModel)
            .filter(MLModel.is_active.is_(True))
            .order_by(MLModel.trained_at.desc())
            .first()
        )
        if active:
            loaded = ml_pipeline.load_from_dir(Path(active.artifact_dir))
            if not loaded:
                logger.warning("Active model v%s artifacts missing; marking untrained.", active.version)
                active.is_active = False
                db.commit()
        else:
            ml_pipeline.clear()
            logger.info("No trained ML model registered yet. Upload a real labeled dataset (e.g., CIC-IDS2017) to train.")

        prune_expired_records(db)
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logger.info("Starting %s v%s (%s mode)...", settings.APP_NAME, settings.APP_VERSION, settings.APP_ENV)
    ws_manager.bind_loop(asyncio.get_running_loop())
    run_migrations()
    _startup_bootstrap()
    yield
    if monitor_service.status == "active":
        monitor_service.stop()
    logger.info("%s shut down cleanly.", settings.APP_NAME)


app = FastAPI(
    title=f"{settings.APP_NAME} API",
    description=(
        "Production-oriented Cyber Threat Detection & Network Security Monitoring API. "
        "Zero simulated traffic, zero synthetic metrics — real Scapy packet metadata, "
        "real CIC-IDS2017 ML pipeline, WebSockets, notifications, and persisted reporting."
    ),
    version=settings.APP_VERSION,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(AuthRateLimitMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(SQLAlchemyError)
async def sqlalchemy_exception_handler(_request: Request, _exc: SQLAlchemyError) -> JSONResponse:
    logger.exception("Database operation failed.")
    return JSONResponse(status_code=503, content={"detail": "Database service error. Please try again later."})


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    logger.exception("Unhandled server exception.")
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})


app.include_router(health.router)
app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(detection.router)
app.include_router(threats.router)
app.include_router(model.router)
app.include_router(monitoring.router)
app.include_router(notifications.router)
app.include_router(reports.router)
app.include_router(settings_api.router)
app.include_router(admin_db.router)
app.include_router(ws.router)
