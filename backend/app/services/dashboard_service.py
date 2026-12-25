"""Strict database-backed dashboard analytics (zero hardcoded or fabricated statistics)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.ml.pipeline import ml_pipeline
from app.models.models import (
    MLModel,
    ModelMetric,
    MonitoringSession,
    NetworkEvent,
    NetworkFlow,
    Threat,
)
from app.monitoring.monitor import monitor_service


def _window_start(window: str) -> Optional[datetime]:
    now = datetime.now(timezone.utc)
    if window == "1h":
        return now - timedelta(hours=1)
    if window == "24h":
        return now - timedelta(hours=24)
    if window == "7d":
        return now - timedelta(days=7)
    if window == "30d":
        return now - timedelta(days=30)
    return None


def get_dashboard_stats(db: Session, window: str = "all") -> Dict[str, Any]:
    since = _window_start(window)

    flow_q = db.query(NetworkFlow)
    threat_q = db.query(Threat)
    event_q = db.query(NetworkEvent)
    if since is not None:
        flow_q = flow_q.filter(NetworkFlow.timestamp >= since)
        threat_q = threat_q.filter(Threat.detected_at >= since)
        event_q = event_q.filter(NetworkEvent.timestamp >= since)

    total_flows = flow_q.count()
    total_packets = event_q.count()
    normal_flows = flow_q.filter(
        NetworkFlow.predicted_category == "Benign",
        NetworkFlow.is_anomaly.is_(False),
    ).count()
    suspicious_flows = flow_q.filter(
        (NetworkFlow.predicted_category.isnot(None) & (NetworkFlow.predicted_category != "Benign"))
        | (NetworkFlow.is_anomaly.is_(True))
    ).count()
    unclassified_flows = flow_q.filter(NetworkFlow.predicted_category.is_(None)).count()
    high_risk_events = flow_q.filter(NetworkFlow.risk_level.in_(["High", "Critical"])).count()
    anomaly_count = flow_q.filter(NetworkFlow.is_anomaly.is_(True)).count()

    total_threats = threat_q.count()
    open_threats = threat_q.filter(Threat.status != "Resolved").count()
    critical_threats = threat_q.filter(Threat.severity == "Critical").count()

    active_sessions = (
        db.query(MonitoringSession).filter(MonitoringSession.status == "active").count()
    )

    # Protocol distribution from real flows
    proto_rows = (
        flow_q.with_entities(NetworkFlow.protocol, func.count(NetworkFlow.id))
        .group_by(NetworkFlow.protocol)
        .order_by(func.count(NetworkFlow.id).desc())
        .all()
    )
    protocol_distribution = [{"protocol": str(p), "count": int(c)} for p, c in proto_rows]

    # Severity breakdown
    sev_rows = (
        threat_q.with_entities(Threat.severity, func.count(Threat.id))
        .group_by(Threat.severity)
        .all()
    )
    severity_breakdown = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for sev, cnt in sev_rows:
        if sev in severity_breakdown:
            severity_breakdown[sev] = int(cnt)

    # Threat category distribution
    cat_rows = (
        threat_q.with_entities(Threat.predicted_category, func.count(Threat.id))
        .group_by(Threat.predicted_category)
        .order_by(func.count(Threat.id).desc())
        .all()
    )
    threat_categories = [{"name": str(cat), "value": int(cnt)} for cat, cnt in cat_rows]

    # Active trained model info (honestly None when untrained)
    active_model = (
        db.query(MLModel)
        .filter(MLModel.is_active.is_(True))
        .order_by(MLModel.trained_at.desc())
        .first()
    )
    model_status = "trained" if (active_model and ml_pipeline.is_trained) else "untrained"
    model_accuracy: Optional[float] = None
    model_f1_macro: Optional[float] = None
    if active_model:
        metric = (
            db.query(ModelMetric)
            .filter(ModelMetric.ml_model_id == active_model.id)
            .first()
        )
        if metric:
            model_accuracy = metric.accuracy
            model_f1_macro = metric.f1_macro

    # Latest real detected threats
    latest_threats = (
        threat_q.order_by(Threat.detected_at.desc()).limit(8).all()
    )
    latest_events = [
        {
            "id": t.id,
            "threat_code": t.threat_code,
            "predicted_category": t.predicted_category,
            "detection_type": t.detection_type,
            "src_ip": t.src_ip,
            "dst_ip": t.dst_ip,
            "protocol": t.protocol,
            "severity": t.severity,
            "prediction_confidence": t.prediction_confidence,
            "is_anomaly": t.is_anomaly,
            "status": t.status,
            "source": t.source,
            "detected_at": t.detected_at.isoformat(),
        }
        for t in latest_threats
    ]

    return {
        "window": window,
        "total_observed_flows": int(total_flows),
        "total_packet_metadata": int(total_packets),
        "normal_classified_flows": int(normal_flows),
        "suspicious_classified_flows": int(suspicious_flows),
        "unclassified_flows": int(unclassified_flows),
        "high_risk_events": int(high_risk_events),
        "anomaly_count": int(anomaly_count),
        "total_threats": int(total_threats),
        "open_threats": int(open_threats),
        "critical_threats": int(critical_threats),
        "active_monitoring_sessions": int(active_sessions),
        "monitoring_status": monitor_service.status,
        "monitoring_interface": monitor_service.interface,
        "model_status": model_status,
        "model_version": active_model.version if active_model else None,
        "model_dataset": active_model.dataset_name if active_model else None,
        "model_accuracy": model_accuracy,
        "model_f1_macro": model_f1_macro,
        "protocol_distribution": protocol_distribution,
        "severity_breakdown": severity_breakdown,
        "threat_categories": threat_categories,
        "latest_events": latest_events,
    }


def get_traffic_timeseries(db: Session, window: str = "24h") -> Dict[str, Any]:
    since = _window_start(window)
    if window == "1h":
        bucket_min = 5
        fmt = "%H:%M"
    elif window == "7d":
        bucket_min = 60 * 12
        fmt = "%b %d"
    elif window == "30d":
        bucket_min = 60 * 24
        fmt = "%b %d"
    else:
        window = "24h"
        bucket_min = 60
        fmt = "%H:00"

    q = db.query(NetworkFlow)
    if since is not None:
        q = q.filter(NetworkFlow.timestamp >= since)
    flows = q.order_by(NetworkFlow.timestamp.asc()).all()

    if not flows:
        return {"window": window, "points": []}

    buckets: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"label": "", "timestamp": "", "normal": 0, "suspicious": 0, "unclassified": 0, "total": 0}
    )

    for f in flows:
        ts = f.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        snapped = (int(ts.timestamp() // 60) // bucket_min) * bucket_min
        dt = datetime.fromtimestamp(snapped * 60, tz=timezone.utc)
        key = dt.isoformat()
        b = buckets[key]
        b["label"] = dt.strftime(fmt)
        b["timestamp"] = key
        b["total"] += 1
        if f.predicted_category is None:
            b["unclassified"] += 1
        elif f.predicted_category == "Benign" and not f.is_anomaly:
            b["normal"] += 1
        else:
            b["suspicious"] += 1

    points = [b for _k, b in sorted(buckets.items(), key=lambda x: x[0])]
    return {"window": window, "points": points[-30:]}
