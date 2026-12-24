"""Real ML Model registry, background training job, rollback & delete endpoints."""

from __future__ import annotations

import json
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.detection import resolve_batch_path
from app.core.config import settings
from app.core.security import get_current_user, require_admin
from app.core.ws_manager import ws_manager
from app.database.session import SessionLocal, get_db
from app.ml.pipeline import EVALUATION_NOTE, ml_pipeline
from app.models.models import MLModel, ModelMetric, User
from app.schemas.schemas import TrainRequest
from app.services.notification_service import create_notification

router = APIRouter(prefix="/api/model", tags=["AI Models"])

_training_lock = threading.Lock()
_training_state: Dict[str, Any] = {
    "status": "idle",  # idle | running | completed | failed
    "job_id": None,
    "dataset_name": None,
    "started_by": None,
    "started_at": None,
    "finished_at": None,
    "version": None,
    "error": None,
}


def _set_training_state(**kwargs: Any) -> Dict[str, Any]:
    with _training_lock:
        _training_state.update(kwargs)
        snap = dict(_training_state)
    ws_manager.broadcast_sync("model_training_status", snap)
    return snap


def _serialize_model_metrics(model: MLModel, metric: ModelMetric) -> Dict[str, Any]:
    return {
        "model_id": model.id,
        "model_name": model.name,
        "version": model.version,
        "algorithm": model.algorithm,
        "dataset_name": model.dataset_name,
        "dataset_sha256": model.dataset_sha256,
        "calibration_method": model.calibration_method,
        "classes": json.loads(model.classes_json),
        "train_samples": metric.train_samples,
        "test_samples": metric.test_samples,
        "dropped_duplicates": metric.dropped_duplicates,
        "missing_values_imputed": metric.missing_values_imputed,
        "feature_count": metric.feature_count,
        "accuracy": metric.accuracy,
        "precision_macro": metric.precision_macro,
        "recall_macro": metric.recall_macro,
        "f1_macro": metric.f1_macro,
        "precision_weighted": metric.precision_weighted,
        "recall_weighted": metric.recall_weighted,
        "f1_weighted": metric.f1_weighted,
        "anomaly_flagged_rate_attacks": metric.anomaly_flagged_rate_attacks,
        "anomaly_flagged_rate_benign": metric.anomaly_flagged_rate_benign,
        "confusion_matrix": json.loads(metric.confusion_matrix_json),
        "classification_report": json.loads(metric.classification_report_json),
        "feature_importances": json.loads(metric.feature_importances_json),
        "notes": metric.notes,
        "trained_by": model.trained_by,
        "trained_at": model.trained_at.isoformat(),
        "evaluation_note": EVALUATION_NOTE,
    }


def _run_training_worker(job_id: str, csv_path: Path, trained_by: str) -> None:
    try:
        meta = ml_pipeline.train_from_csv(csv_path, trained_by=trained_by)
        db = SessionLocal()
        try:
            db.query(MLModel).update({MLModel.is_active: False})
            model_row = MLModel(
                name=meta["model_name"],
                version=meta["version"],
                algorithm=meta["algorithm"],
                dataset_name=meta["dataset_name"],
                dataset_sha256=meta["dataset_sha256"],
                artifact_dir=meta["artifact_dir"],
                classes_json=json.dumps(meta["classes"]),
                feature_names_json=json.dumps(meta["feature_names"]),
                calibration_method=meta["calibration_method"],
                is_active=True,
                trained_by=trained_by,
            )
            db.add(model_row)
            db.flush()

            metric_row = ModelMetric(
                ml_model_id=model_row.id,
                train_samples=meta["train_samples"],
                test_samples=meta["test_samples"],
                dropped_duplicates=meta["dropped_duplicates"],
                missing_values_imputed=meta["missing_values_imputed"],
                feature_count=meta["feature_count"],
                accuracy=meta["accuracy"],
                precision_macro=meta["precision_macro"],
                recall_macro=meta["recall_macro"],
                f1_macro=meta["f1_macro"],
                precision_weighted=meta["precision_weighted"],
                recall_weighted=meta["recall_weighted"],
                f1_weighted=meta["f1_weighted"],
                anomaly_flagged_rate_attacks=meta["anomaly_flagged_rate_attacks"],
                anomaly_flagged_rate_benign=meta["anomaly_flagged_rate_benign"],
                confusion_matrix_json=json.dumps(meta["confusion_matrix"]),
                classification_report_json=json.dumps(meta["classification_report"]),
                feature_importances_json=json.dumps(meta["feature_importances"]),
                notes=meta["notes"],
            )
            db.add(metric_row)
            db.commit()
            db.refresh(model_row)
            db.refresh(metric_row)

            create_notification(
                db=db,
                title=f"Model v{model_row.version} Trained",
                message=(
                    f"Dataset: {model_row.dataset_name}. Accuracy: {metric_row.accuracy * 100:.2f}%, "
                    f"Macro F1: {metric_row.f1_macro * 100:.2f}%."
                ),
                severity="Info",
                event_type="model",
            )
            ws_manager.broadcast_sync(
                "model_updated",
                {
                    "version": model_row.version,
                    "accuracy": metric_row.accuracy,
                    "f1_macro": metric_row.f1_macro,
                },
            )
        finally:
            db.close()

        _set_training_state(
            status="completed",
            job_id=job_id,
            version=meta["version"],
            finished_at=datetime.now(timezone.utc).isoformat(),
            error=None,
        )
    except Exception as exc:
        err_msg = str(exc)
        _set_training_state(
            status="failed",
            job_id=job_id,
            finished_at=datetime.now(timezone.utc).isoformat(),
            error=err_msg,
        )
        db = SessionLocal()
        try:
            create_notification(
                db=db,
                title="Model Training Failed",
                message=err_msg,
                severity="High",
                event_type="model",
            )
        finally:
            db.close()


@router.get("/datasets")
def list_available_datasets(_current_user: User = Depends(get_current_user)) -> dict:
    files = sorted(settings.DATASET_DIR.glob("*.csv"))
    return {
        "datasets_dir": str(settings.DATASET_DIR),
        "items": [
            {"filename": f.name, "size_mb": round(f.stat().st_size / (1024 * 1024), 2)}
            for f in files
        ],
    }


@router.get("/training-status")
def get_training_status(_current_user: User = Depends(get_current_user)) -> dict:
    with _training_lock:
        return dict(_training_state)


@router.get("/metrics")
def get_active_metrics(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    active = (
        db.query(MLModel).filter(MLModel.is_active.is_(True)).order_by(MLModel.trained_at.desc()).first()
    )
    if not active or not ml_pipeline.is_trained:
        return {
            "status": "untrained",
            "message": "Model not trained. Upload a real labeled cybersecurity CSV (e.g., CIC-IDS2017) to train and evaluate.",
            "metrics": None,
        }
    metric = db.query(ModelMetric).filter(ModelMetric.ml_model_id == active.id).first()
    if not metric:
        return {"status": "untrained", "message": "Model evaluation metrics unavailable.", "metrics": None}
    return {
        "status": "trained",
        "message": f"Active model v{active.version} loaded.",
        "metrics": _serialize_model_metrics(active, metric),
    }


@router.get("/metrics/history")
def get_model_history(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict:
    models = db.query(MLModel).order_by(MLModel.trained_at.desc()).limit(25).all()
    items: List[Dict[str, Any]] = []
    for m in models:
        metric = db.query(ModelMetric).filter(ModelMetric.ml_model_id == m.id).first()
        items.append(
            {
                "id": m.id,
                "version": m.version,
                "dataset_name": m.dataset_name,
                "calibration_method": m.calibration_method,
                "classes": json.loads(m.classes_json),
                "is_active": m.is_active,
                "trained_by": m.trained_by,
                "trained_at": m.trained_at.isoformat(),
                "accuracy": metric.accuracy if metric else None,
                "f1_macro": metric.f1_macro if metric else None,
            }
        )
    return {"items": items}


@router.post("/train", status_code=status.HTTP_202_ACCEPTED)
def start_background_training(
    payload: TrainRequest,
    admin: User = Depends(require_admin),
) -> dict:
    """Kick off non-blocking ML training job in a background worker thread."""
    with _training_lock:
        if _training_state["status"] == "running":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Training job '{_training_state['job_id']}' is already running.",
            )

    csv_path: Optional[Path] = None
    if payload.batch_id:
        csv_path = resolve_batch_path(payload.batch_id)
    elif payload.dataset_filename:
        safe_name = Path(payload.dataset_filename).name
        candidate = (settings.DATASET_DIR / safe_name).resolve()
        if candidate.exists() and candidate.parent == settings.DATASET_DIR.resolve():
            csv_path = candidate
        else:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Dataset '{safe_name}' not found in backend/datasets/.",
            )
    else:
        available = sorted(settings.DATASET_DIR.glob("*.csv"))
        if not available:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Dataset unavailable. Upload a labeled CIC-IDS2017 CSV or place one in backend/datasets/.",
            )
        csv_path = available[0]

    job_id = f"TRN-{uuid.uuid4().hex[:8].upper()}"
    snap = _set_training_state(
        status="running",
        job_id=job_id,
        dataset_name=csv_path.name,
        started_by=admin.username,
        started_at=datetime.now(timezone.utc).isoformat(),
        finished_at=None,
        version=None,
        error=None,
    )
    threading.Thread(
        target=_run_training_worker,
        args=(job_id, csv_path, admin.username),
        daemon=True,
    ).start()
    return {
        "message": f"Background training started for '{csv_path.name}' ({job_id}).",
        "job": snap,
    }


@router.post("/{model_id}/activate")
def activate_model_version(
    model_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    """Activate / rollback to a previously trained real model version."""
    model_row = db.query(MLModel).filter(MLModel.id == model_id).first()
    if not model_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Model version not found.")
    loaded = ml_pipeline.load_from_dir(Path(model_row.artifact_dir))
    if not loaded:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Serialized artifacts for v{model_row.version} are missing or unreadable.",
        )
    db.query(MLModel).update({MLModel.is_active: False})
    model_row.is_active = True
    db.commit()
    ws_manager.broadcast_sync("model_updated", {"version": model_row.version})
    create_notification(
        db=db,
        title=f"Activated Model v{model_row.version}",
        message=f"Model rollback/switch executed by {admin.username}.",
        severity="Info",
        event_type="model",
    )
    return {"message": f"Model v{model_row.version} is now active.", "version": model_row.version}


@router.delete("/{model_id}")
def delete_model_version(
    model_id: int,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> dict:
    model_row = db.query(MLModel).filter(MLModel.id == model_id).first()
    if not model_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Model version not found.")
    if model_row.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete the currently active model. Activate another version first.",
        )
    artifact_dir = Path(model_row.artifact_dir).resolve()
    if artifact_dir.exists() and settings.MODEL_DIR.resolve() in artifact_dir.parents:
        shutil.rmtree(artifact_dir, ignore_errors=True)
    ver = model_row.version
    db.delete(model_row)
    db.commit()
    return {"message": f"Deleted model version v{ver}."}
