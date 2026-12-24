"""Authorized real Scapy network monitoring API endpoints (no simulation fallback)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.security import get_current_user, require_admin
from app.database.session import get_db
from app.models.models import MonitoringSession, NetworkEvent, NetworkFlow, User
from app.monitoring.monitor import discover_network_interfaces, monitor_service
from app.schemas.schemas import MonitoringStartRequest, MonitoringStatusResponse

router = APIRouter(prefix="/api/monitoring", tags=["Network Monitoring"])


@router.get("/interfaces")
def get_interfaces(_current_user: User = Depends(get_current_user)) -> dict:
    return discover_network_interfaces()


@router.get("/status", response_model=MonitoringStatusResponse)
def get_status(_current_user: User = Depends(get_current_user)) -> MonitoringStatusResponse:
    return MonitoringStatusResponse(**monitor_service.get_status_dict())


@router.post("/start", response_model=MonitoringStatusResponse)
def start_monitoring(
    payload: MonitoringStartRequest,
    admin: User = Depends(require_admin),
) -> MonitoringStatusResponse:
    try:
        state = monitor_service.start(
            interface=payload.interface.strip(),
            flow_timeout_seconds=payload.flow_timeout_seconds,
            started_by=admin.username,
        )
        return MonitoringStatusResponse(**state)
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/stop", response_model=MonitoringStatusResponse)
def stop_monitoring(_admin: User = Depends(require_admin)) -> MonitoringStatusResponse:
    return MonitoringStatusResponse(**monitor_service.stop())


@router.get("/events")
def get_real_flows_and_sessions(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    flows = (
        db.query(NetworkFlow)
        .order_by(NetworkFlow.timestamp.desc())
        .limit(limit)
        .all()
    )
    packet_count = db.query(NetworkEvent).count()
    sessions = (
        db.query(MonitoringSession)
        .order_by(MonitoringSession.started_at.desc())
        .limit(15)
        .all()
    )
    return {
        "total_packet_metadata": packet_count,
        "events": [
            {
                "id": f.id,
                "src_ip": f.src_ip,
                "dst_ip": f.dst_ip,
                "src_port": f.src_port,
                "dst_port": f.dst_port,
                "protocol": f.protocol,
                "flow_duration_us": f.flow_duration_us,
                "total_fwd_packets": f.total_fwd_packets,
                "total_bwd_packets": f.total_bwd_packets,
                "flow_bytes_per_s": f.flow_bytes_per_s,
                "flow_packets_per_s": f.flow_packets_per_s,
                "model_version": f.model_version,
                "predicted_category": f.predicted_category,
                "prediction_confidence": f.prediction_confidence,
                "is_anomaly": f.is_anomaly,
                "anomaly_score": f.anomaly_score,
                "risk_level": f.risk_level,
                "source": f.source,
                "timestamp": f.timestamp.isoformat(),
            }
            for f in flows
        ],
        "sessions": [
            {
                "id": s.id,
                "session_code": s.session_code,
                "interface": s.interface,
                "status": s.status,
                "started_by": s.started_by,
                "packets_captured": s.packets_captured,
                "flows_generated": s.flows_generated,
                "threats_detected": s.threats_detected,
                "error_message": s.error_message,
                "started_at": s.started_at.isoformat(),
                "stopped_at": s.stopped_at.isoformat() if s.stopped_at else None,
            }
            for s in sessions
        ],
    }
