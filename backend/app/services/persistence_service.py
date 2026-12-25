"""Persist real NetworkFlow records, Threat alerts & notifications (zero fabrication)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.ws_manager import ws_manager
from app.ml.features import THREAT_GUIDANCE
from app.models.models import NetworkFlow, SystemSetting, Threat
from app.services.notification_service import create_notification

SEVERITY_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


def _alert_prefs(db: Session) -> Dict[str, Any]:
    kv = {r.key: r.value for r in db.query(SystemSetting).all()}
    return {
        "auto_alert_enabled": kv.get("auto_alert_enabled", "true").lower() == "true",
        "anomaly_alert_enabled": kv.get("anomaly_alert_enabled", "true").lower() == "true",
        "min_alert_severity": kv.get("min_alert_severity", "Low"),
    }


def persist_raw_flows(
    db: Session,
    raw_flows: List[Dict[str, Any]],
    source: str,
    session_id: Optional[int] = None,
) -> List[NetworkFlow]:
    """Persist real captured flows when NO trained ML model is available yet."""
    created: List[NetworkFlow] = []
    for f in raw_flows:
        flow = NetworkFlow(
            session_id=session_id,
            source=source,
            timestamp=datetime.now(timezone.utc),
            src_ip=str(f["src_ip"])[:64],
            dst_ip=str(f["dst_ip"])[:64],
            src_port=int(f.get("src_port", 0)),
            dst_port=int(f.get("dst_port", 0)),
            protocol=str(f.get("protocol", "OTHER"))[:16],
            flow_duration_us=float(f.get("flow_duration", 0.0)),
            total_fwd_packets=int(f.get("total_fwd_packets", 0)),
            total_bwd_packets=int(f.get("total_bwd_packets", 0)),
            total_bytes=float(f.get("total_length_fwd_packets", 0.0))
            + float(f.get("total_length_bwd_packets", 0.0)),
            flow_bytes_per_s=float(f.get("flow_bytes_per_s", 0.0)),
            flow_packets_per_s=float(f.get("flow_packets_per_s", 0.0)),
            model_version=None,
            predicted_category=None,
            prediction_confidence=None,
            is_anomaly=None,
            anomaly_score=None,
            risk_level="Unknown",
        )
        db.add(flow)
        db.flush()
        created.append(flow)
    db.commit()

    for flow in created:
        ws_manager.broadcast_sync(
            "network_flow",
            {
                "id": flow.id,
                "src_ip": flow.src_ip,
                "dst_ip": flow.dst_ip,
                "src_port": flow.src_port,
                "dst_port": flow.dst_port,
                "protocol": flow.protocol,
                "total_fwd_packets": flow.total_fwd_packets,
                "total_bwd_packets": flow.total_bwd_packets,
                "flow_bytes_per_s": flow.flow_bytes_per_s,
                "predicted_category": None,
                "is_anomaly": None,
                "risk_level": "Unknown",
                "source": flow.source,
                "timestamp": flow.timestamp.isoformat(),
            },
        )
    return created


def persist_scored_flows(
    db: Session,
    predictions: List[Dict[str, Any]],
    source: str,
    session_id: Optional[int] = None,
    batch_id: Optional[str] = None,
) -> Tuple[List[NetworkFlow], List[Threat]]:
    """Persist real ML-evaluated flows and emit alerts/notifications when warranted."""
    prefs = _alert_prefs(db)
    min_rank = SEVERITY_RANK.get(prefs["min_alert_severity"], 0)

    flows: List[NetworkFlow] = []
    threats: List[Threat] = []

    for pred in predictions:
        ts_raw = pred.get("timestamp")
        try:
            ts = (
                datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                if isinstance(ts_raw, str)
                else datetime.now(timezone.utc)
            )
        except ValueError:
            ts = datetime.now(timezone.utc)

        flow = NetworkFlow(
            session_id=session_id,
            source=source,
            batch_id=batch_id,
            timestamp=ts,
            src_ip=str(pred["src_ip"])[:64],
            dst_ip=str(pred["dst_ip"])[:64],
            src_port=int(pred.get("src_port", 0)),
            dst_port=int(pred.get("dst_port", 0)),
            protocol=str(pred.get("protocol", "TCP"))[:16],
            flow_duration_us=float(pred.get("flow_duration_us", 0.0)),
            total_fwd_packets=int(pred.get("total_fwd_packets", 0)),
            total_bwd_packets=int(pred.get("total_bwd_packets", 0)),
            total_bytes=float(pred.get("total_bytes", 0.0)),
            flow_bytes_per_s=float(pred.get("flow_bytes_per_s", 0.0)),
            flow_packets_per_s=float(pred.get("flow_packets_per_s", 0.0)),
            model_version=str(pred["model_version"]),
            predicted_category=str(pred["predicted_category"]),
            prediction_confidence=float(pred["prediction_confidence"]),
            is_anomaly=bool(pred["is_anomaly"]),
            anomaly_score=float(pred["anomaly_score"]),
            risk_level=str(pred["risk_level"]),
        )
        db.add(flow)
        db.flush()
        flows.append(flow)
        pred["flow_id"] = flow.id

        is_attack_pred = flow.predicted_category != "Benign"
        is_anom = bool(flow.is_anomaly)
        should_alert_cls = is_attack_pred and prefs["auto_alert_enabled"]
        should_alert_anom = (not is_attack_pred) and is_anom and prefs["anomaly_alert_enabled"]

        if should_alert_cls or should_alert_anom:
            severity = flow.risk_level if is_attack_pred else "Medium"
            if SEVERITY_RANK.get(severity, 0) < min_rank:
                pred["threat_id"] = None
                continue

            if is_attack_pred and is_anom:
                det_type = "both"
            elif is_attack_pred:
                det_type = "classification"
            else:
                det_type = "anomaly"

            category = flow.predicted_category if is_attack_pred else "Anomalous Behavior"
            desc, rec = THREAT_GUIDANCE.get(
                flow.predicted_category if is_attack_pred else "Other Suspicious",
                THREAT_GUIDANCE["Other Suspicious"],
            )
            if not is_attack_pred and is_anom:
                desc = (
                    "Unsupervised Isolation Forest flagged this flow as statistically unusual "
                    "compared to benign baseline traffic. This is an anomaly signal, not a classified attack."
                )

            threat = Threat(
                threat_code=f"THR-{uuid.uuid4().hex[:8].upper()}",
                flow_id=flow.id,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                src_port=flow.src_port,
                dst_port=flow.dst_port,
                protocol=flow.protocol,
                predicted_category=category,
                detection_type=det_type,
                model_version=flow.model_version or "unknown",
                prediction_confidence=flow.prediction_confidence,
                is_anomaly=is_anom,
                anomaly_score=flow.anomaly_score,
                severity=severity,
                status="Open",
                source=source,
                description=desc,
                recommendation=rec,
                detected_at=ts,
            )
            db.add(threat)
            db.flush()
            threats.append(threat)
            pred["threat_id"] = threat.id
        else:
            pred["threat_id"] = None

    db.commit()

    # Broadcast real updates (capped per batch to prevent WS flooding on large CSV uploads)
    for flow in flows[-15:]:
        ws_manager.broadcast_sync(
            "network_flow",
            {
                "id": flow.id,
                "src_ip": flow.src_ip,
                "dst_ip": flow.dst_ip,
                "src_port": flow.src_port,
                "dst_port": flow.dst_port,
                "protocol": flow.protocol,
                "total_fwd_packets": flow.total_fwd_packets,
                "total_bwd_packets": flow.total_bwd_packets,
                "flow_bytes_per_s": flow.flow_bytes_per_s,
                "predicted_category": flow.predicted_category,
                "prediction_confidence": flow.prediction_confidence,
                "is_anomaly": flow.is_anomaly,
                "risk_level": flow.risk_level,
                "source": flow.source,
                "timestamp": flow.timestamp.isoformat(),
            },
        )

    for th in threats[-10:]:
        ws_manager.broadcast_sync(
            "threat_detected",
            {
                "id": th.id,
                "threat_code": th.threat_code,
                "predicted_category": th.predicted_category,
                "severity": th.severity,
                "src_ip": th.src_ip,
                "dst_ip": th.dst_ip,
                "detection_type": th.detection_type,
                "detected_at": th.detected_at.isoformat(),
            },
        )

    # Emit notifications for High/Critical threats (summary if large batch)
    high_threats = [t for t in threats if t.severity in {"High", "Critical"}]
    if len(high_threats) == 1:
        t = high_threats[0]
        create_notification(
            db=db,
            title=f"Potential {t.predicted_category} ({t.severity})",
            message=f"Model v{t.model_version} flagged flow {t.src_ip} -> {t.dst_ip}:{t.dst_port} ({t.protocol}). Review recommended.",
            severity=t.severity,
            event_type="threat" if t.detection_type != "anomaly" else "anomaly",
            related_threat_id=t.id,
        )
    elif len(high_threats) > 1:
        create_notification(
            db=db,
            title=f"{len(high_threats)} High/Critical potential threats flagged",
            message=f"Source: {source}. Highest alert includes {high_threats[0].predicted_category} from {high_threats[0].src_ip}.",
            severity="Critical" if any(t.severity == "Critical" for t in high_threats) else "High",
            event_type="threat",
            related_threat_id=high_threats[0].id,
        )

    return flows, threats
