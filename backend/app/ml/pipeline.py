"""Real-data ML pipeline: CIC-IDS2017 compatible validation, leak-free training & inference.

STRICT NO-DEMO POLICY:
- Never generates synthetic data.
- Never invents metrics or predictions.
- Reports untrained state honestly until trained on a real labeled CSV dataset.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, OneHotEncoder, StandardScaler

from app.core.config import settings
from app.ml.features import (
    ALL_MODEL_FEATURES,
    CATEGORICAL_FEATURES,
    LABEL_COLUMN_CANDIDATES,
    NUMERIC_FEATURES,
    compute_risk_level,
    normalize_column_name,
    normalize_label,
    normalize_protocol,
)

logger = logging.getLogger(__name__)

ARTIFACT_NAMES = (
    "classifier.joblib",
    "iso_forest.joblib",
    "preprocessor.joblib",
    "label_encoder.joblib",
    "metadata.json",
)

EVALUATION_NOTE = (
    "Accuracy alone is insufficient for Intrusion Detection Systems due to heavy class imbalance "
    "(benign flows typically dominate). Review per-class Precision, Recall, Macro F1-score, and "
    "the Confusion Matrix separately from unsupervised Isolation Forest anomaly rates. "
    "Model predictions indicate statistical similarity to training labels and are NOT proof of confirmed attacks."
)


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def standardize_dataframe(df: pd.DataFrame) -> Tuple[pd.DataFrame, int, List[str]]:
    """Normalize CICFlowMeter headers, coerce numeric columns, sanitize infinities.

    Returns (cleaned_df, missing_numeric_count, matched_numeric_features).
    """
    renamed_cols: Dict[str, str] = {}
    used: set[str] = set()
    for col in df.columns:
        norm = normalize_column_name(str(col))
        if norm in used:
            renamed_cols[col] = f"__dup_{norm}_{len(renamed_cols)}"
        else:
            renamed_cols[col] = norm
            used.add(norm)

    clean_df = df.rename(columns=renamed_cols).copy()
    matched_numeric: List[str] = []
    missing_count = 0

    for feat in NUMERIC_FEATURES:
        if feat in clean_df.columns:
            series = pd.to_numeric(clean_df[feat], errors="coerce").replace(
                [np.inf, -np.inf], np.nan
            )
            missing_count += int(series.isna().sum())
            clean_df[feat] = series
            if series.notna().any():
                matched_numeric.append(feat)
        else:
            clean_df[feat] = np.nan

    if "protocol" in clean_df.columns:
        clean_df["protocol"] = clean_df["protocol"].apply(normalize_protocol)
    else:
        clean_df["protocol"] = "TCP"

    if "src_ip" not in clean_df.columns:
        clean_df["src_ip"] = "unknown"
    else:
        clean_df["src_ip"] = clean_df["src_ip"].fillna("unknown").astype(str).str.strip()

    if "dst_ip" not in clean_df.columns:
        clean_df["dst_ip"] = "unknown"
    else:
        clean_df["dst_ip"] = clean_df["dst_ip"].fillna("unknown").astype(str).str.strip()

    if "src_port" not in clean_df.columns:
        clean_df["src_port"] = 0
    else:
        clean_df["src_port"] = (
            pd.to_numeric(clean_df["src_port"], errors="coerce").fillna(0).astype(int)
        )

    if "dst_port" in clean_df.columns:
        clean_df["dst_port"] = pd.to_numeric(clean_df["dst_port"], errors="coerce")
    else:
        clean_df["dst_port"] = 0

    return clean_df, missing_count, matched_numeric


def _build_preprocessor() -> ColumnTransformer:
    numeric_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    categorical_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("encoder", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("num", numeric_pipeline, NUMERIC_FEATURES),
            ("cat", categorical_pipeline, CATEGORICAL_FEATURES),
        ],
        remainder="drop",
    )


def _extract_feature_names(preprocessor: ColumnTransformer) -> List[str]:
    names: List[str] = []
    num_tx = preprocessor.named_transformers_.get("num")
    if num_tx is not None and "imputer" in num_tx.named_steps:
        imputer: SimpleImputer = num_tx.named_steps["imputer"]
        if hasattr(imputer, "statistics_"):
            kept_mask = ~np.isnan(imputer.statistics_)
            names.extend([f for f, keep in zip(NUMERIC_FEATURES, kept_mask) if keep])
        else:
            names.extend(NUMERIC_FEATURES)
    else:
        names.extend(NUMERIC_FEATURES)
    cat_tx = preprocessor.named_transformers_.get("cat")
    if cat_tx is not None:
        enc: OneHotEncoder = cat_tx.named_steps["encoder"]
        names.extend([str(n) for n in enc.get_feature_names_out(CATEGORICAL_FEATURES)])
    return names


class RealMLPipeline:
    """Manages versioned, real-data-trained Random Forest + Isolation Forest models."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.classifier: Any = None
        self.raw_rf: Optional[RandomForestClassifier] = None
        self.iso_forest: Optional[IsolationForest] = None
        self.preprocessor: Optional[ColumnTransformer] = None
        self.label_encoder: Optional[LabelEncoder] = None
        self.metadata: Optional[Dict[str, Any]] = None

    @property
    def is_trained(self) -> bool:
        return all(
            obj is not None
            for obj in (
                self.classifier,
                self.iso_forest,
                self.preprocessor,
                self.label_encoder,
                self.metadata,
            )
        )

    @property
    def active_version(self) -> Optional[str]:
        return self.metadata.get("version") if self.metadata else None

    def load_from_dir(self, artifact_dir: Path) -> bool:
        if not artifact_dir.exists():
            return False
        if not all((artifact_dir / name).exists() for name in ARTIFACT_NAMES):
            return False
        try:
            clf = joblib.load(artifact_dir / "classifier.joblib")
            iso = joblib.load(artifact_dir / "iso_forest.joblib")
            pre = joblib.load(artifact_dir / "preprocessor.joblib")
            le = joblib.load(artifact_dir / "label_encoder.joblib")
            meta = json.loads((artifact_dir / "metadata.json").read_text(encoding="utf-8"))
            with self._lock:
                self.classifier = clf
                self.iso_forest = iso
                self.preprocessor = pre
                self.label_encoder = le
                self.metadata = meta
            logger.info(
                "Loaded trained model v%s from %s (classes=%s)",
                meta.get("version"),
                artifact_dir,
                meta.get("classes"),
            )
            return True
        except Exception as exc:
            logger.exception("Failed loading model from %s: %s", artifact_dir, exc)
            return False

    def clear(self) -> None:
        with self._lock:
            self.classifier = None
            self.raw_rf = None
            self.iso_forest = None
            self.preprocessor = None
            self.label_encoder = None
            self.metadata = None

    def train_from_csv(
        self,
        csv_path: Path,
        trained_by: str = "admin",
    ) -> Dict[str, Any]:
        """Train leak-free Random Forest + Isolation Forest strictly on a real labeled CSV."""
        if not csv_path.exists():
            raise FileNotFoundError(f"Dataset file not found: {csv_path}")

        dataset_sha256 = compute_file_sha256(csv_path)
        raw_df = pd.read_csv(csv_path, low_memory=False)
        if raw_df.empty:
            raise ValueError("Dataset CSV contains no rows.")

        clean_df, missing_count, matched_numeric = standardize_dataframe(raw_df)
        if len(matched_numeric) < 5:
            raise ValueError(
                f"Dataset has only {len(matched_numeric)} recognized CICFlowMeter numeric features. "
                "At least 5 compatible features are required."
            )

        label_col = next((c for c in LABEL_COLUMN_CANDIDATES if c in clean_df.columns), None)
        if not label_col:
            raise ValueError(
                "Training CSV must include a label column (e.g., 'Label', 'attack_cat', or 'class')."
            )

        clean_df["__target__"] = clean_df[label_col].apply(normalize_label)

        # Remove exact feature+label duplicates before splitting to prevent data leakage
        before_dedup = len(clean_df)
        clean_df = clean_df.drop_duplicates(subset=ALL_MODEL_FEATURES + ["__target__"]).reset_index(drop=True)
        dropped_dups = before_dedup - len(clean_df)

        # Keep classes with >= 2 examples for stratified split
        counts = clean_df["__target__"].value_counts()
        valid_classes = counts[counts >= 2].index.tolist()
        clean_df = clean_df[clean_df["__target__"].isin(valid_classes)].reset_index(drop=True)
        if len(valid_classes) < 2:
            raise ValueError(
                "Training dataset must contain at least 2 distinct label classes with at least 2 rows each."
            )
        if len(clean_df) < 40:
            raise ValueError(
                f"Dataset too small for reliable evaluation ({len(clean_df)} unique valid rows; minimum 40)."
            )

        X = clean_df[ALL_MODEL_FEATURES].copy()
        y_raw = clean_df["__target__"].values

        le = LabelEncoder()
        y = le.fit_transform(y_raw)
        class_names = [str(c) for c in le.classes_]

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.20, random_state=42, stratify=y
        )

        # Fit preprocessing STRICTLY on training split
        preprocessor = _build_preprocessor()
        X_train_proc = preprocessor.fit_transform(X_train)
        X_test_proc = preprocessor.transform(X_test)

        # Base Random Forest
        base_rf = RandomForestClassifier(
            n_estimators=220,
            max_depth=20,
            min_samples_split=4,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        )
        base_rf.fit(X_train_proc, y_train)

        # Calibrate probabilities when every class has sufficient training samples
        _uniq, train_counts = np.unique(y_train, return_counts=True)
        if int(train_counts.min()) >= 10:
            calibrated = CalibratedClassifierCV(
                estimator=RandomForestClassifier(
                    n_estimators=180,
                    max_depth=20,
                    min_samples_split=4,
                    min_samples_leaf=2,
                    class_weight="balanced_subsample",
                    random_state=42,
                    n_jobs=-1,
                ),
                method="sigmoid",
                cv=3,
            )
            calibrated.fit(X_train_proc, y_train)
            classifier = calibrated
            calibration_method = "sigmoid_cv3"
        else:
            classifier = base_rf
            calibration_method = "raw_rf_proba"

        # Train unsupervised Isolation Forest strictly on Benign training flows when sufficient
        benign_idx = class_names.index("Benign") if "Benign" in class_names else None
        if benign_idx is not None and int(np.sum(y_train == benign_idx)) >= 50:
            X_iso_train = X_train_proc[y_train == benign_idx]
            iso_note = "Isolation Forest trained exclusively on Benign training flows."
        else:
            X_iso_train = X_train_proc
            iso_note = "Insufficient Benign-only training samples; Isolation Forest fitted on full training split."

        iso_forest = IsolationForest(
            n_estimators=180,
            contamination=0.05,
            random_state=42,
            n_jobs=-1,
        )
        iso_forest.fit(X_iso_train)

        # Evaluate supervised classifier on held-out test set
        y_pred = classifier.predict(X_test_proc)
        acc = float(accuracy_score(y_test, y_pred))
        prec_m, rec_m, f1_m, _ = precision_recall_fscore_support(
            y_test, y_pred, average="macro", zero_division=0
        )
        prec_w, rec_w, f1_w, _ = precision_recall_fscore_support(
            y_test, y_pred, average="weighted", zero_division=0
        )
        cm = confusion_matrix(y_test, y_pred, labels=list(range(len(class_names))))
        report = classification_report(
            y_test,
            y_pred,
            labels=list(range(len(class_names))),
            target_names=class_names,
            output_dict=True,
            zero_division=0,
        )

        # Evaluate unsupervised Isolation Forest separately
        iso_preds = iso_forest.predict(X_test_proc)
        is_anom_test = iso_preds == -1
        anom_attack_rate: Optional[float] = None
        anom_benign_rate: Optional[float] = None
        if benign_idx is not None:
            attack_mask = y_test != benign_idx
            benign_mask = y_test == benign_idx
            if np.any(attack_mask):
                anom_attack_rate = round(float(np.mean(is_anom_test[attack_mask])), 5)
            if np.any(benign_mask):
                anom_benign_rate = round(float(np.mean(is_anom_test[benign_mask])), 5)

        feature_names = _extract_feature_names(preprocessor)
        importances = sorted(
            [
                {"feature": name, "importance": round(float(val), 5)}
                for name, val in zip(feature_names, base_rf.feature_importances_)
            ],
            key=lambda item: item["importance"],
            reverse=True,
        )[:15]

        version = datetime.now(timezone.utc).strftime("%Y.%m.%d.%H%M%S")
        artifact_dir = settings.MODEL_DIR / f"v{version}"
        artifact_dir.mkdir(parents=True, exist_ok=True)

        metadata = {
            "model_name": "RandomForest + IsolationForest",
            "version": version,
            "algorithm": f"RandomForestClassifier ({calibration_method}) + IsolationForest",
            "dataset_name": csv_path.name,
            "dataset_sha256": dataset_sha256,
            "artifact_dir": str(artifact_dir),
            "calibration_method": calibration_method,
            "classes": class_names,
            "feature_names": feature_names,
            "matched_numeric_features": matched_numeric,
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "dropped_duplicates": int(dropped_dups),
            "missing_values_imputed": int(missing_count),
            "feature_count": int(len(feature_names)),
            "accuracy": round(acc, 5),
            "precision_macro": round(float(prec_m), 5),
            "recall_macro": round(float(rec_m), 5),
            "f1_macro": round(float(f1_m), 5),
            "precision_weighted": round(float(prec_w), 5),
            "recall_weighted": round(float(rec_w), 5),
            "f1_weighted": round(float(f1_w), 5),
            "anomaly_flagged_rate_attacks": anom_attack_rate,
            "anomaly_flagged_rate_benign": anom_benign_rate,
            "confusion_matrix": cm.tolist(),
            "classification_report": report,
            "feature_importances": importances,
            "trained_by": trained_by,
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "notes": (
                f"Trained on '{csv_path.name}' ({len(clean_df)} unique rows after removing {dropped_dups} duplicates). "
                f"Stratified 80/20 split. Preprocessor fit strictly on training split. {iso_note}"
            ),
            "evaluation_note": EVALUATION_NOTE,
        }

        joblib.dump(classifier, artifact_dir / "classifier.joblib")
        joblib.dump(iso_forest, artifact_dir / "iso_forest.joblib")
        joblib.dump(preprocessor, artifact_dir / "preprocessor.joblib")
        joblib.dump(le, artifact_dir / "label_encoder.joblib")
        (artifact_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

        with self._lock:
            self.classifier = classifier
            self.raw_rf = base_rf
            self.iso_forest = iso_forest
            self.preprocessor = preprocessor
            self.label_encoder = le
            self.metadata = metadata

        logger.info("Trained real model v%s on %s (acc=%.4f, macro_f1=%.4f)", version, csv_path.name, acc, f1_m)
        return metadata

    def predict_dataframe(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Run real inference ONLY if a trained model is active; raises RuntimeError otherwise."""
        if not self.is_trained:
            raise RuntimeError(
                "Model not trained. Upload a real labeled cybersecurity dataset (e.g., CIC-IDS2017) to train first."
            )

        clean_df, _missing, _matched = standardize_dataframe(df)
        X = clean_df[ALL_MODEL_FEATURES].copy()

        with self._lock:
            assert self.preprocessor is not None
            assert self.classifier is not None
            assert self.iso_forest is not None
            assert self.label_encoder is not None
            assert self.metadata is not None

            X_proc = self.preprocessor.transform(X)
            proba = self.classifier.predict_proba(X_proc)
            pred_indices = np.argmax(proba, axis=1)
            confidences = np.max(proba, axis=1)
            pred_labels = self.label_encoder.inverse_transform(pred_indices)

            iso_preds = self.iso_forest.predict(X_proc)
            iso_scores = self.iso_forest.decision_function(X_proc)
            model_ver = str(self.metadata["version"])

        now_iso = datetime.now(timezone.utc).isoformat()
        results: List[Dict[str, Any]] = []
        for idx in range(len(clean_df)):
            row = clean_df.iloc[idx]
            pred_class = str(pred_labels[idx])
            confidence = round(float(confidences[idx]), 4)
            is_anomaly = bool(iso_preds[idx] == -1)
            anomaly_score = round(float(iso_scores[idx]), 5)
            risk_level = compute_risk_level(pred_class, confidence, is_anomaly)

            def _sf(val: Any) -> float:
                try:
                    f = float(val)
                    return 0.0 if np.isnan(f) or np.isinf(f) else round(f, 2)
                except (TypeError, ValueError):
                    return 0.0

            def _si(val: Any) -> int:
                try:
                    f = float(val)
                    return 0 if np.isnan(f) or np.isinf(f) else int(f)
                except (TypeError, ValueError):
                    return 0

            fwd_b = _sf(row.get("total_length_fwd_packets"))
            bwd_b = _sf(row.get("total_length_bwd_packets"))

            results.append(
                {
                    "row_index": idx,
                    "src_ip": str(row.get("src_ip") or "unknown"),
                    "dst_ip": str(row.get("dst_ip") or "unknown"),
                    "src_port": _si(row.get("src_port")),
                    "dst_port": _si(row.get("dst_port")),
                    "protocol": str(row.get("protocol") or "TCP"),
                    "flow_duration_us": _sf(row.get("flow_duration")),
                    "total_fwd_packets": _si(row.get("total_fwd_packets")),
                    "total_bwd_packets": _si(row.get("total_bwd_packets")),
                    "total_bytes": round(fwd_b + bwd_b, 2),
                    "flow_bytes_per_s": _sf(row.get("flow_bytes_per_s")),
                    "flow_packets_per_s": _sf(row.get("flow_packets_per_s")),
                    "model_version": model_ver,
                    "predicted_category": pred_class,
                    "prediction_confidence": confidence,
                    "is_anomaly": is_anomaly,
                    "anomaly_score": anomaly_score,
                    "risk_level": risk_level,
                    "timestamp": now_iso,
                }
            )
        return results


ml_pipeline = RealMLPipeline()
