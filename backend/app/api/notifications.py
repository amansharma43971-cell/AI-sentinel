"""Real notification history & read-state endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database.session import get_db
from app.models.models import Notification, User
from app.schemas.schemas import NotificationResponse

router = APIRouter(prefix="/api/notifications", tags=["Notifications"])


@router.get("")
def list_notifications(
    unread_only: bool = Query(default=False),
    limit: int = Query(default=40, ge=1, le=100),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    q = db.query(Notification)
    if unread_only:
        q = q.filter(Notification.is_read.is_(False))
    unread_count = db.query(Notification).filter(Notification.is_read.is_(False)).count()
    items = q.order_by(Notification.created_at.desc()).limit(limit).all()
    return {
        "unread_count": unread_count,
        "items": [NotificationResponse.model_validate(i).model_dump() for i in items],
    }


@router.patch("/{notification_id}/read", response_model=NotificationResponse)
def mark_read(
    notification_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> NotificationResponse:
    notif = db.query(Notification).filter(Notification.id == notification_id).first()
    if not notif:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found.")
    notif.is_read = True
    db.commit()
    db.refresh(notif)
    return NotificationResponse.model_validate(notif)


@router.post("/read-all")
def mark_all_read(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    count = (
        db.query(Notification)
        .filter(Notification.is_read.is_(False))
        .update({Notification.is_read: True})
    )
    db.commit()
    return {"marked_read": int(count)}
