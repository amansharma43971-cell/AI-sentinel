"""Real notification service with DB persistence, WebSocket push, and optional SMTP."""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage
from typing import Optional

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.ws_manager import ws_manager
from app.models.models import Notification, SystemSetting

logger = logging.getLogger(__name__)


def _send_smtp_email(recipient: str, subject: str, body: str) -> bool:
    """Send a real SMTP alert email ONLY when SMTP environment variables are configured."""
    if not settings.smtp_configured or not recipient:
        return False
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = settings.SMTP_FROM
        msg["To"] = recipient
        msg.set_content(body)

        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=8) as server:
            if settings.SMTP_USE_TLS:
                server.starttls()
            server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
            server.send_message(msg)
        return True
    except Exception as exc:
        logger.warning("SMTP alert delivery failed: %s", exc)
        return False


def create_notification(
    db: Session,
    title: str,
    message: str,
    severity: str = "Info",
    event_type: str = "system",
    related_threat_id: Optional[int] = None,
    user_id: Optional[int] = None,
    commit: bool = True,
) -> Notification:
    """Persist a real backend notification, optionally email via SMTP, and broadcast over WS."""
    email_sent = False
    if event_type in {"threat", "anomaly"} and severity in {"High", "Critical"}:
        kv = {r.key: r.value for r in db.query(SystemSetting).all()}
        if kv.get("email_alerts_enabled", "false").lower() == "true":
            recipient = kv.get("alert_email_recipient", "").strip()
            email_sent = _send_smtp_email(
                recipient=recipient,
                subject=f"[AI Sentinel - {severity}] {title}",
                body=f"{message}\n\nNote: ML detections are analytical indicators and should be verified by a security analyst.",
            )

    notif = Notification(
        user_id=user_id,
        title=title[:160],
        message=message,
        severity=severity,
        event_type=event_type,
        related_threat_id=related_threat_id,
        is_read=False,
        email_sent=email_sent,
    )
    db.add(notif)
    if commit:
        db.commit()
        db.refresh(notif)
    else:
        db.flush()

    ws_manager.broadcast_sync(
        "notification",
        {
            "id": notif.id,
            "title": notif.title,
            "message": notif.message,
            "severity": notif.severity,
            "event_type": notif.event_type,
            "related_threat_id": notif.related_threat_id,
            "is_read": notif.is_read,
            "email_sent": notif.email_sent,
            "created_at": notif.created_at.isoformat(),
        },
    )
    return notif
