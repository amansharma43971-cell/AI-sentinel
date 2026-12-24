"""System, monitoring, alert preferences & SMTP status settings endpoints with strict RBAC."""

from __future__ import annotations

import json
from typing import Dict

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import get_current_user
from app.database.session import get_db
from app.ml.pipeline import ml_pipeline
from app.models.models import MLModel, SystemSetting, User
from app.schemas.schemas import SettingsUpdateRequest, UserResponse

router = APIRouter(prefix="/api/settings", tags=["Settings"])


def _kv(db: Session) -> Dict[str, str]:
    return {r.key: r.value for r in db.query(SystemSetting).all()}


def _upsert(db: Session, key: str, value: str) -> None:
    row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
    if row:
        row.value = value
    else:
        db.add(SystemSetting(key=key, value=value, description=""))


@router.get("")
def get_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    kv = _kv(db)
    active = (
        db.query(MLModel).filter(MLModel.is_active.is_(True)).order_by(MLModel.trained_at.desc()).first()
    )
    return {
        "profile": UserResponse.model_validate(current_user).model_dump(),
        "monitoring": {
            "default_interface": kv.get("default_interface", settings.DEFAULT_NETWORK_INTERFACE),
            "flow_timeout_seconds": float(kv.get("flow_timeout_seconds", str(settings.FLOW_IDLE_TIMEOUT_SECONDS))),
            "retention_days": int(kv.get("retention_days", "30")),
        },
        "alerts": {
            "auto_alert_enabled": kv.get("auto_alert_enabled", "true").lower() == "true",
            "anomaly_alert_enabled": kv.get("anomaly_alert_enabled", "true").lower() == "true",
            "min_alert_severity": kv.get("min_alert_severity", "Low"),
            "email_alerts_enabled": kv.get("email_alerts_enabled", "false").lower() == "true",
            "alert_email_recipient": kv.get("alert_email_recipient", current_user.email),
            "smtp_configured": settings.smtp_configured,
        },
        "model": {
            "status": "trained" if (active and ml_pipeline.is_trained) else "untrained",
            "name": active.name if active else None,
            "version": active.version if active else None,
            "dataset_name": active.dataset_name if active else None,
            "calibration_method": active.calibration_method if active else None,
            "classes": json.loads(active.classes_json) if active else [],
            "trained_at": active.trained_at.isoformat() if active else None,
        },
    }


@router.put("")
def update_settings(
    payload: SettingsUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    # Profile updates allowed for any authenticated user
    if payload.full_name is not None:
        current_user.full_name = payload.full_name.strip() or current_user.full_name
    if payload.email is not None:
        new_email = payload.email.strip().lower()
        if "@" not in new_email or "." not in new_email.split("@")[-1]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Please provide a valid email address.",
            )
        conflict = (
            db.query(User)
            .filter(User.email == new_email, User.id != current_user.id)
            .first()
        )
        if conflict:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email address is already in use by another account.",
            )
        current_user.email = new_email

    # Global system settings require administrator role
    has_global_changes = any(
        val is not None
        for val in (
            payload.default_interface,
            payload.flow_timeout_seconds,
            payload.retention_days,
            payload.auto_alert_enabled,
            payload.anomaly_alert_enabled,
            payload.min_alert_severity,
            payload.email_alerts_enabled,
            payload.alert_email_recipient,
        )
    )
    if has_global_changes and current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required to modify global system settings.",
        )

    if current_user.role == "admin":
        if payload.default_interface is not None:
            _upsert(db, "default_interface", payload.default_interface.strip())
        if payload.flow_timeout_seconds is not None:
            _upsert(db, "flow_timeout_seconds", str(payload.flow_timeout_seconds))
        if payload.retention_days is not None:
            _upsert(db, "retention_days", str(payload.retention_days))
        if payload.auto_alert_enabled is not None:
            _upsert(db, "auto_alert_enabled", str(payload.auto_alert_enabled).lower())
        if payload.anomaly_alert_enabled is not None:
            _upsert(db, "anomaly_alert_enabled", str(payload.anomaly_alert_enabled).lower())
        if payload.min_alert_severity is not None:
            _upsert(db, "min_alert_severity", payload.min_alert_severity)
        if payload.email_alerts_enabled is not None:
            _upsert(db, "email_alerts_enabled", str(payload.email_alerts_enabled).lower())
        if payload.alert_email_recipient is not None:
            _upsert(db, "alert_email_recipient", payload.alert_email_recipient.strip())

    db.commit()
    db.refresh(current_user)
    return {
        "message": "Settings updated successfully.",
        "settings": get_settings(db=db, current_user=current_user),
    }
