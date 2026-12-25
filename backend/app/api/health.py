"""Application and database health check endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Response, status

from app.core.config import settings
from app.core.ws_manager import ws_manager
from app.database.connection import check_database_connection
from app.ml.pipeline import ml_pipeline
from app.monitoring.monitor import monitor_service
from app.schemas.health import DatabaseHealthResponse, HealthResponse

router = APIRouter(prefix="/api/health", tags=["Health"])


@router.get("", response_model=HealthResponse)
def health_check(response: Response) -> HealthResponse:
    db_info = check_database_connection()
    if not db_info["connected"]:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return HealthResponse(
        status="ok" if db_info["connected"] else "degraded",
        service=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.APP_ENV,
        database_status=db_info["status"],
        monitoring_status=monitor_service.status,
        model_status="trained" if ml_pipeline.is_trained else "untrained",
        ws_clients=ws_manager.client_count,
    )


@router.get("/database", response_model=DatabaseHealthResponse)
def database_health(response: Response) -> DatabaseHealthResponse:
    db_info = check_database_connection()
    if not db_info["connected"]:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return DatabaseHealthResponse(**db_info)
