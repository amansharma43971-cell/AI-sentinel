"""Real CSV upload validation & ML prediction endpoints (zero synthetic fallback)."""

from __future__ import annotations

import hashlib
import io
import uuid
from pathlib import Path
from typing import Dict

import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import get_current_user
from app.database.session import get_db
from app.ml.features import LABEL_COLUMN_CANDIDATES, THREAT_GUIDANCE
from app.ml.pipeline import ml_pipeline, standardize_dataframe
from app.models.models import NetworkFlow, User
from app.schemas.schemas import PredictRequest, UploadCsvResponse
from app.services.persistence_service import persist_scored_flows

router = APIRouter(prefix="/api/detection", tags=["Threat Detection"])

UPLOADED_BATCHES: Dict[str, Path] = {}
MAX_INFERENCE_ROWS = 10000


def resolve_batch_path(batch_id: str) -> Path:
    if batch_id in UPLOADED_BATCHES and UPLOADED_BATCHES[batch_id].exists():
        return UPLOADED_BATCHES[batch_id]
    safe_name = Path(batch_id).name
    candidate = (settings.UPLOAD_DIR / f"{safe_name}.csv").resolve()
    if candidate.exists() and candidate.parent == settings.UPLOAD_DIR.resolve():
        return candidate
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Upload batch '{batch_id}' not found. Please upload the CSV again.",
    )


@router.post("/upload", response_model=UploadCsvResponse)
async def upload_csv(
    file: UploadFile = File(...),
    _current_user: User = Depends(get_current_user),
) -> UploadCsvResponse:
    if not file.filename:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No file selected.")

    clean_name = Path(file.filename).name.replace("..", "").strip() or "upload.csv"
    ext = Path(clean_name).suffix.lower()
    if ext not in settings.ALLOWED_UPLOAD_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '{ext}'. Only .csv files are permitted.",
        )

    content = await file.read()
    if not content:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded CSV is empty.")
    if len(content) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum size limit of {settings.MAX_UPLOAD_SIZE_MB} MB.",
        )

    sha256 = hashlib.sha256(content).hexdigest()
    try:
        raw_df = pd.read_csv(io.BytesIO(content), low_memory=False)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse CSV file: {exc}",
        ) from exc

    if raw_df.empty:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="CSV contains no data rows.")

    clean_df, missing_count, matched_numeric = standardize_dataframe(raw_df)
    if len(matched_numeric) < 5:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"CSV contains only {len(matched_numeric)} recognized CICFlowMeter numeric columns. "
                "Provide at least 5 compatible features (e.g., Flow Duration, Total Fwd Packets, "
                "Flow Bytes/s, Flow Packets/s, Dst Port, SYN Flag Count)."
            ),
        )

    label_col = next((c for c in LABEL_COLUMN_CANDIDATES if c in clean_df.columns), None)
    batch_id = f"BAT-{uuid.uuid4().hex[:10].upper()}"
    saved_path = settings.UPLOAD_DIR / f"{batch_id}.csv"
    # Save original content so training preserves exact raw labels & headers
    saved_path.write_bytes(content)
    UPLOADED_BATCHES[batch_id] = saved_path

    preview_cols = [
        c
        for c in [
            "src_ip", "dst_ip", "dst_port", "protocol",
            "flow_duration", "total_fwd_packets", "total_bwd_packets",
            "flow_bytes_per_s", "flow_packets_per_s",
        ]
        if c in clean_df.columns
    ]
    if label_col and label_col not in preview_cols:
        preview_cols.append(label_col)

    preview_rows = clean_df[preview_cols].head(6).fillna("").to_dict(orient="records")

    return UploadCsvResponse(
        batch_id=batch_id,
        filename=clean_name,
        file_sha256=sha256,
        total_rows=int(len(raw_df)),
        columns_detected=matched_numeric,
        has_label_column=label_col is not None,
        label_column=label_col,
        missing_values_count=missing_count,
        preview_rows=preview_rows,
        message=(
            f"Validated {len(raw_df):,} rows from '{clean_name}' "
            f"({len(matched_numeric)} model features matched"
            + (f", label column '{label_col}' detected — eligible for training" if label_col else ", no label column — inference only")
            + ")."
        ),
    )


@router.post("/predict")
def predict_batch(
    payload: PredictRequest,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    if not ml_pipeline.is_trained:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Model not trained. Upload a real labeled dataset (e.g., CIC-IDS2017) on the AI Models page to train first.",
        )

    csv_path = resolve_batch_path(payload.batch_id)
    df = pd.read_csv(csv_path, low_memory=False)
    if len(df) > MAX_INFERENCE_ROWS:
        df = df.head(MAX_INFERENCE_ROWS).copy()

    predictions = ml_pipeline.predict_dataframe(df)
    if payload.save_to_db:
        persist_scored_flows(
            db=db,
            predictions=predictions,
            source="csv_upload",
            batch_id=payload.batch_id,
        )

    class_summary: Dict[str, int] = {}
    risk_summary: Dict[str, int] = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    anomaly_count = 0
    for p in predictions:
        c = p["predicted_category"]
        class_summary[c] = class_summary.get(c, 0) + 1
        risk_summary[p["risk_level"]] = risk_summary.get(p["risk_level"], 0) + 1
        if p["is_anomaly"]:
            anomaly_count += 1
        if c == "Benign":
            p["recommended_action"] = (
                "Anomaly flagged on a benign-classified flow: inspect flow metadata and verify against host logs."
                if p["is_anomaly"]
                else "No action required. Continue routine monitoring."
            )
        else:
            p["recommended_action"] = THREAT_GUIDANCE.get(
                c, THREAT_GUIDANCE["Other Suspicious"]
            )[1]

    return {
        "batch_id": payload.batch_id,
        "model_version": ml_pipeline.active_version,
        "calibration_method": ml_pipeline.metadata.get("calibration_method") if ml_pipeline.metadata else "none",
        "supported_classes": list(ml_pipeline.metadata.get("classes", [])) if ml_pipeline.metadata else [],
        "total_predicted": len(predictions),
        "anomaly_count": anomaly_count,
        "class_summary": class_summary,
        "risk_summary": risk_summary,
        "predictions": predictions[:500],
        "disclaimer": (
            "Classifications represent statistical ML predictions based on the active model's training dataset, "
            "not confirmed attacks. Anomaly flags from Isolation Forest are reported separately."
        ),
    }


@router.get("/history")
def detection_history(
    limit: int = Query(default=40, ge=1, le=200),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    rows = (
        db.query(NetworkFlow)
        .filter(NetworkFlow.source == "csv_upload")
        .order_by(NetworkFlow.timestamp.desc())
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": r.id,
                "batch_id": r.batch_id,
                "src_ip": r.src_ip,
                "dst_ip": r.dst_ip,
                "dst_port": r.dst_port,
                "protocol": r.protocol,
                "model_version": r.model_version,
                "predicted_category": r.predicted_category,
                "prediction_confidence": r.prediction_confidence,
                "is_anomaly": r.is_anomaly,
                "anomaly_score": r.anomaly_score,
                "risk_level": r.risk_level,
                "timestamp": r.timestamp.isoformat(),
            }
            for r in rows
        ]
    }
