"""Real reporting endpoints: daily/weekly/monthly summaries, persisted reports, CSV/PDF export."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse, Response
from sqlalchemy.orm import Session

from app.core.security import get_current_user, require_admin
from app.database.session import get_db
from app.models.models import Report, User
from app.services.report_service import build_report_summary, generate_and_persist_report

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("")
def list_reports(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    rows = db.query(Report).order_by(Report.created_at.desc()).limit(50).all()
    return {
        "items": [
            {
                "id": r.id,
                "report_code": r.report_code,
                "period": r.period,
                "format": r.format,
                "data_source": r.data_source,
                "date_from": r.date_from.isoformat() if r.date_from else None,
                "date_to": r.date_to.isoformat(),
                "total_flows": r.total_flows,
                "total_threats": r.total_threats,
                "filename": r.filename,
                "generated_by": r.generated_by,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.get("/summary")
def report_summary(
    period: str = Query(default="weekly", pattern="^(daily|weekly|monthly|all)$"),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    summary = build_report_summary(db, period=period)
    summary["threats_preview"] = [
        {
            "id": t.id,
            "threat_code": t.threat_code,
            "predicted_category": t.predicted_category,
            "severity": t.severity,
            "status": t.status,
            "src_ip": t.src_ip,
            "dst_ip": t.dst_ip,
            "prediction_confidence": t.prediction_confidence,
            "detected_at": t.detected_at.isoformat(),
        }
        for t in summary["threats"][:15]
    ]
    del summary["threats"]
    return summary


@router.get("/export")
def export_report(
    format: str = Query(default="csv", pattern="^(csv|pdf)$"),
    period: str = Query(default="weekly", pattern="^(daily|weekly|monthly|all)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    rec, data = generate_and_persist_report(
        db=db, period=period, fmt=format, generated_by=current_user.username
    )
    media = "application/pdf" if format == "pdf" else "text/csv; charset=utf-8"
    return Response(
        content=data,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{rec.filename}"'},
    )


@router.get("/{report_id}/download")
def download_saved_report(
    report_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> FileResponse:
    rec = db.query(Report).filter(Report.id == report_id).first()
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    path = Path(rec.file_path)
    if not path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report file missing on disk.")
    media = "application/pdf" if rec.format == "pdf" else "text/csv"
    return FileResponse(path=str(path), media_type=media, filename=rec.filename)


@router.delete("/{report_id}")
def delete_report(
    report_id: int,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> dict:
    rec = db.query(Report).filter(Report.id == report_id).first()
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    path = Path(rec.file_path)
    if path.exists():
        try:
            path.unlink()
        except OSError:
            pass
    db.delete(rec)
    db.commit()
    return {"message": f"Report {rec.report_code} deleted."}
