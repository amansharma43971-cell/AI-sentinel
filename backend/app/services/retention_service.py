"""Real retention pruning service enforcing configured retention_days."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Dict

from sqlalchemy.orm import Session

from app.models.models import (
    AuthAuditLog,
    NetworkEvent,
    NetworkFlow,
    Notification,
    SystemSetting,
)

logger = logging.getLogger(__name__)


def prune_expired_records(db: Session) -> Dict[str, int]:
    """Delete operational telemetry records older than configured retention_days."""
    setting = db.query(SystemSetting).filter(SystemSetting.key == "retention_days").first()
    try:
        retention_days = max(1, min(365, int(setting.value))) if setting else 30
    except ValueError:
        retention_days = 30

    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)

    deleted_packets = db.query(NetworkEvent).filter(NetworkEvent.timestamp < cutoff).delete()
    deleted_notifs = (
        db.query(Notification)
        .filter(Notification.created_at < cutoff, Notification.is_read.is_(True))
        .delete()
    )
    deleted_audits = db.query(AuthAuditLog).filter(AuthAuditLog.created_at < cutoff).delete()
    # Preserve flows referenced by active/unresolved threats via SET NULL on Threat.flow_id
    deleted_flows = db.query(NetworkFlow).filter(NetworkFlow.timestamp < cutoff).delete()

    db.commit()
    summary = {
        "retention_days": retention_days,
        "deleted_packets": int(deleted_packets),
        "deleted_flows": int(deleted_flows),
        "deleted_notifications": int(deleted_notifs),
        "deleted_audit_logs": int(deleted_audits),
    }
    if any(v > 0 for k, v in summary.items() if k != "retention_days"):
        logger.info("Retention cleanup complete: %s", summary)
    return summary
