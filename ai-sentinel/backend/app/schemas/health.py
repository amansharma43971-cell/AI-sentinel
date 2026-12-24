"""Pydantic response schemas for application and database health endpoints."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    environment: str
    database_status: str
    monitoring_status: str
    model_status: str
    ws_clients: int


class DatabaseHealthResponse(BaseModel):
    status: str
    connected: bool
    dialect: str
    latency_ms: Optional[float] = None
    table_count: Optional[int] = None
    alembic_revision: Optional[str] = None
