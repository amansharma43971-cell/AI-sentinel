"""Real database-backed dashboard analytics endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database.session import get_db
from app.models.models import User
from app.services.dashboard_service import get_dashboard_stats, get_traffic_timeseries

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats")
def dashboard_stats(
    window: str = Query(default="all", pattern="^(1h|24h|7d|30d|all)$"),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    return get_dashboard_stats(db, window=window)


@router.get("/traffic")
def dashboard_traffic(
    window: str = Query(default="24h", pattern="^(1h|24h|7d|30d)$"),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    return get_traffic_timeseries(db, window=window)
