"""Pydantic v2 request and response schemas for AI Sentinel."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


# --- Auth ---
class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=5, max_length=128)
    full_name: str = Field(default="Security Analyst", max_length=128)
    password: str = Field(..., min_length=8, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    failed_login_attempts: int = 0
    locked_until: Optional[datetime] = None
    last_login_at: Optional[datetime] = None
    created_at: datetime


class AuthTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_at: datetime
    session_id: int
    user: UserResponse


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(..., min_length=16, max_length=256)


class UserSessionResponse(BaseModel):
    id: int
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    is_current: bool = False


class AuthAuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: Optional[int] = None
    username: str
    event_type: str
    success: bool
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    detail: Optional[str] = None
    created_at: datetime


class AdminUserUpdateRequest(BaseModel):
    role: Optional[str] = Field(default=None, pattern="^(admin|analyst)$")
    is_active: Optional[bool] = None
    unlock: bool = False


class AdminUserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=5, max_length=128)
    full_name: str = Field(default="Security Analyst", max_length=128)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(default="analyst", pattern="^(admin|analyst)$")


# --- Monitoring ---
class MonitoringStartRequest(BaseModel):
    interface: str = Field(..., min_length=1, max_length=64)
    flow_timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)


class MonitoringStatusResponse(BaseModel):
    status: str  # active | inactive | error | permission_denied
    is_active: bool
    session_id: Optional[int] = None
    session_code: Optional[str] = None
    interface: Optional[str] = None
    scapy_available: bool
    status_message: str
    error_detail: Optional[str] = None
    packets_captured: int
    flows_generated: int
    threats_detected: int
    started_at: Optional[datetime] = None
    model_trained: bool


# --- Detection & ML ---
class UploadCsvResponse(BaseModel):
    batch_id: str
    filename: str
    file_sha256: str
    total_rows: int
    columns_detected: List[str]
    has_label_column: bool
    label_column: Optional[str] = None
    missing_values_count: int
    preview_rows: List[Dict[str, Any]]
    message: str


class PredictRequest(BaseModel):
    batch_id: str = Field(..., min_length=4, max_length=64)
    save_to_db: bool = True


class TrainRequest(BaseModel):
    batch_id: Optional[str] = Field(default=None, max_length=64)
    dataset_filename: Optional[str] = Field(default=None, max_length=255)


class ModelMetricsResponse(BaseModel):
    model_id: int
    model_name: str
    version: str
    algorithm: str
    dataset_name: str
    dataset_sha256: str
    calibration_method: str
    classes: List[str]
    train_samples: int
    test_samples: int
    dropped_duplicates: int
    missing_values_imputed: int
    feature_count: int
    accuracy: float
    precision_macro: float
    recall_macro: float
    f1_macro: float
    precision_weighted: float
    recall_weighted: float
    f1_weighted: float
    anomaly_flagged_rate_attacks: Optional[float] = None
    anomaly_flagged_rate_benign: Optional[float] = None
    confusion_matrix: List[List[int]]
    classification_report: Dict[str, Any]
    feature_importances: List[Dict[str, Any]]
    notes: str
    trained_at: datetime
    evaluation_note: str


# --- Threats & Notes ---
class InvestigationNoteCreate(BaseModel):
    content: str = Field(..., min_length=2, max_length=2000)


class InvestigationNoteResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    threat_id: int
    author_username: str
    content: str
    status_change: Optional[str] = None
    created_at: datetime


class ThreatResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    threat_code: str
    flow_id: Optional[int] = None
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    predicted_category: str
    detection_type: str
    model_version: str
    prediction_confidence: Optional[float] = None
    is_anomaly: bool
    anomaly_score: Optional[float] = None
    severity: str
    status: str
    source: str
    description: str
    recommendation: str
    detected_at: datetime
    updated_at: datetime
    notes: List[InvestigationNoteResponse] = []


class ThreatStatusUpdateRequest(BaseModel):
    status: str = Field(..., pattern="^(Open|Investigating|Resolved)$")
    note: Optional[str] = Field(default=None, max_length=2000)


# --- Notifications ---
class NotificationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    message: str
    severity: str
    event_type: str
    related_threat_id: Optional[int] = None
    is_read: bool
    email_sent: bool
    created_at: datetime


# --- Settings ---
class SettingsUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, max_length=128)
    email: Optional[str] = Field(default=None, max_length=128)
    default_interface: Optional[str] = Field(default=None, max_length=64)
    flow_timeout_seconds: Optional[float] = Field(default=None, ge=1.0, le=30.0)
    auto_alert_enabled: Optional[bool] = None
    anomaly_alert_enabled: Optional[bool] = None
    min_alert_severity: Optional[str] = Field(
        default=None, pattern="^(Low|Medium|High|Critical)$"
    )
    email_alerts_enabled: Optional[bool] = None
    alert_email_recipient: Optional[str] = Field(default=None, max_length=128)
    retention_days: Optional[int] = Field(default=None, ge=1, le=365)
