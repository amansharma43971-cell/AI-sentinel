"""Threat investigation & audit notes endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database.session import get_db
from app.models.models import InvestigationNote, Threat, User
from app.schemas.schemas import (
    InvestigationNoteCreate,
    InvestigationNoteResponse,
    ThreatResponse,
    ThreatStatusUpdateRequest,
)

router = APIRouter(prefix="/api/threats", tags=["Threat Investigation"])


@router.get("")
def list_threats(
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    category: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    q = db.query(Threat)
    if severity and severity != "All":
        q = q.filter(Threat.severity == severity)
    if status_filter and status_filter != "All":
        q = q.filter(Threat.status == status_filter)
    if category and category != "All":
        q = q.filter(Threat.predicted_category == category)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(
            or_(
                Threat.src_ip.ilike(term),
                Threat.dst_ip.ilike(term),
                Threat.threat_code.ilike(term),
                Threat.predicted_category.ilike(term),
            )
        )
    if date_from:
        try:
            q = q.filter(Threat.detected_at >= datetime.fromisoformat(date_from.replace("Z", "+00:00")))
        except ValueError:
            pass
    if date_to:
        try:
            dt = datetime.fromisoformat(date_to.replace("Z", "+00:00"))
            if len(date_to) == 10:
                dt = dt.replace(hour=23, minute=59, second=59, tzinfo=timezone.utc)
            q = q.filter(Threat.detected_at <= dt)
        except ValueError:
            pass

    total = q.count()
    items = q.order_by(Threat.detected_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [ThreatResponse.model_validate(i).model_dump() for i in items],
    }


@router.get("/{threat_id}", response_model=ThreatResponse)
def get_threat(
    threat_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> ThreatResponse:
    threat = db.query(Threat).filter(Threat.id == threat_id).first()
    if not threat:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat not found.")
    return ThreatResponse.model_validate(threat)


@router.patch("/{threat_id}/status", response_model=ThreatResponse)
def update_status(
    threat_id: int,
    payload: ThreatStatusUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ThreatResponse:
    threat = db.query(Threat).filter(Threat.id == threat_id).first()
    if not threat:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat not found.")
    prev = threat.status
    threat.status = payload.status
    threat.updated_at = datetime.now(timezone.utc)

    if payload.note and payload.note.strip():
        db.add(
            InvestigationNote(
                threat_id=threat.id,
                author_id=current_user.id,
                author_username=current_user.username,
                content=payload.note.strip(),
                status_change=f"{prev} -> {payload.status}" if prev != payload.status else None,
            )
        )
    elif prev != payload.status:
        db.add(
            InvestigationNote(
                threat_id=threat.id,
                author_id=current_user.id,
                author_username=current_user.username,
                content=f"Status updated from {prev} to {payload.status}.",
                status_change=f"{prev} -> {payload.status}",
            )
        )

    db.commit()
    db.refresh(threat)
    return ThreatResponse.model_validate(threat)


@router.post("/{threat_id}/notes", response_model=InvestigationNoteResponse, status_code=status.HTTP_201_CREATED)
def add_note(
    threat_id: int,
    payload: InvestigationNoteCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> InvestigationNoteResponse:
    threat = db.query(Threat).filter(Threat.id == threat_id).first()
    if not threat:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat not found.")
    note = InvestigationNote(
        threat_id=threat.id,
        author_id=current_user.id,
        author_username=current_user.username,
        content=payload.content.strip(),
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    return InvestigationNoteResponse.model_validate(note)
