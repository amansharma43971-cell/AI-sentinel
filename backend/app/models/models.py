"""Production SQLAlchemy ORM models for AI Sentinel (PostgreSQL-ready)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """Authenticated platform user (admin or analyst)."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('admin', 'analyst')", name="ck_users_role"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    email: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(128), default="Security Analyst", nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="admin", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    notes: Mapped[List["InvestigationNote"]] = relationship("InvestigationNote", back_populates="author")
    sessions: Mapped[List["UserSession"]] = relationship(
        "UserSession", back_populates="user", cascade="all, delete-orphan"
    )


class UserSession(Base):
    """Persistent DB-backed refresh & access session registry (survives restarts)."""

    __tablename__ = "user_sessions"
    __table_args__ = (
        Index("ix_user_sessions_user_revoked", "user_id", "revoked_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    access_jti: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    refresh_token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped[User] = relationship("User", back_populates="sessions")


class AuthAuditLog(Base):
    """Immutable security audit trail of authentication & RBAC actions."""

    __tablename__ = "auth_audit_logs"
    __table_args__ = (
        Index("ix_auth_audit_event_ts", "event_type", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    username: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    success: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)


class MonitoringSession(Base):
    """Real Scapy authorized packet capture session."""

    __tablename__ = "monitoring_sessions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'stopping', 'inactive', 'error', 'permission_denied')",
            name="ck_monitoring_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    session_code: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    interface: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    started_by: Mapped[str] = mapped_column(String(64), nullable=False)
    packets_captured: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    flows_generated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    threats_detected: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    stopped_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    events: Mapped[List["NetworkEvent"]] = relationship("NetworkEvent", back_populates="session")
    flows: Mapped[List["NetworkFlow"]] = relationship("NetworkFlow", back_populates="session")


class NetworkEvent(Base):
    """Captured packet metadata ONLY (no packet payloads stored)."""

    __tablename__ = "network_events"
    __table_args__ = (
        Index("ix_network_events_ts_proto", "timestamp", "protocol"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    session_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("monitoring_sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    src_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    src_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    packet_size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    tcp_flags: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)

    session: Mapped[Optional[MonitoringSession]] = relationship("MonitoringSession", back_populates="events")


class MLModel(Base):
    """Registry of real trained ML model versions (no synthetic/fake entries)."""

    __tablename__ = "ml_models"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(128), nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(255), nullable=False)
    dataset_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_dir: Mapped[str] = mapped_column(String(512), nullable=False)
    classes_json: Mapped[str] = mapped_column(Text, nullable=False)
    feature_names_json: Mapped[str] = mapped_column(Text, nullable=False)
    calibration_method: Mapped[str] = mapped_column(String(64), default="none", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True, nullable=False)
    trained_by: Mapped[str] = mapped_column(String(64), default="system", nullable=False)
    trained_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    metrics: Mapped[Optional["ModelMetric"]] = relationship(
        "ModelMetric", back_populates="ml_model", uselist=False, cascade="all, delete-orphan"
    )


class ModelMetric(Base):
    """Genuine held-out test set evaluation metrics linked to an MLModel version."""

    __tablename__ = "model_metrics"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    ml_model_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("ml_models.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    train_samples: Mapped[int] = mapped_column(Integer, nullable=False)
    test_samples: Mapped[int] = mapped_column(Integer, nullable=False)
    dropped_duplicates: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    missing_values_imputed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    feature_count: Mapped[int] = mapped_column(Integer, nullable=False)

    accuracy: Mapped[float] = mapped_column(Float, nullable=False)
    precision_macro: Mapped[float] = mapped_column(Float, nullable=False)
    recall_macro: Mapped[float] = mapped_column(Float, nullable=False)
    f1_macro: Mapped[float] = mapped_column(Float, nullable=False)
    precision_weighted: Mapped[float] = mapped_column(Float, nullable=False)
    recall_weighted: Mapped[float] = mapped_column(Float, nullable=False)
    f1_weighted: Mapped[float] = mapped_column(Float, nullable=False)

    # Unsupervised Isolation Forest metrics kept explicitly separate from supervised metrics
    anomaly_flagged_rate_attacks: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    anomaly_flagged_rate_benign: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    confusion_matrix_json: Mapped[str] = mapped_column(Text, nullable=False)
    classification_report_json: Mapped[str] = mapped_column(Text, nullable=False)
    feature_importances_json: Mapped[str] = mapped_column(Text, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    ml_model: Mapped[MLModel] = relationship("MLModel", back_populates="metrics")


class NetworkFlow(Base):
    """Aggregated bidirectional network flow record with optional real ML assessment."""

    __tablename__ = "network_flows"
    __table_args__ = (
        Index("ix_network_flows_ts_src", "timestamp", "src_ip"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    session_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("monitoring_sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # "live_capture" | "csv_upload"
    batch_id: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    src_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    src_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), index=True, nullable=False)

    flow_duration_us: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    total_fwd_packets: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_bwd_packets: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_bytes: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    flow_bytes_per_s: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    flow_packets_per_s: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    # Real ML inference outputs (NULL when no trained model exists!)
    model_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    predicted_category: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    prediction_confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    is_anomaly: Mapped[Optional[bool]] = mapped_column(Boolean, index=True, nullable=True)
    anomaly_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    risk_level: Mapped[str] = mapped_column(String(16), default="Unknown", index=True, nullable=False)

    session: Mapped[Optional[MonitoringSession]] = relationship("MonitoringSession", back_populates="flows")
    threat: Mapped[Optional["Threat"]] = relationship("Threat", back_populates="flow", uselist=False)


class Threat(Base):
    """Potential security alert generated from real ML predictions or anomalies."""

    __tablename__ = "threats"
    __table_args__ = (
        CheckConstraint("severity IN ('Low', 'Medium', 'High', 'Critical')", name="ck_threat_severity"),
        CheckConstraint("status IN ('Open', 'Investigating', 'Resolved')", name="ck_threat_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    threat_code: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    flow_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("network_flows.id", ondelete="SET NULL"), nullable=True, index=True
    )
    src_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    src_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)

    predicted_category: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    detection_type: Mapped[str] = mapped_column(String(32), default="classification", nullable=False)  # classification | anomaly | both
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    prediction_confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    anomaly_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="Open", index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)  # "live_capture" | "csv_upload"
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    flow: Mapped[Optional[NetworkFlow]] = relationship("NetworkFlow", back_populates="threat")
    notes: Mapped[List["InvestigationNote"]] = relationship(
        "InvestigationNote", back_populates="threat", cascade="all, delete-orphan", order_by="InvestigationNote.created_at.desc()"
    )


class InvestigationNote(Base):
    """Timestamped analyst investigation notes attached to a Threat."""

    __tablename__ = "investigation_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    threat_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("threats.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    author_username: Mapped[str] = mapped_column(String(64), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    status_change: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    threat: Mapped[Threat] = relationship("Threat", back_populates="notes")
    author: Mapped[Optional[User]] = relationship("User", back_populates="notes")


class Notification(Base):
    """Real backend-generated notification records (never fabricated)."""

    __tablename__ = "notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="Info", index=True, nullable=False)  # Info | Low | Medium | High | Critical
    event_type: Mapped[str] = mapped_column(String(64), default="system", nullable=False)  # threat | anomaly | monitoring | model | report
    related_threat_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("threats.id", ondelete="SET NULL"), nullable=True
    )
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    email_sent: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)


class Report(Base):
    """Persisted record of every generated security report."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    report_code: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    period: Mapped[str] = mapped_column(String(32), nullable=False)  # daily | weekly | monthly | all
    format: Mapped[str] = mapped_column(String(16), nullable=False)  # csv | pdf
    data_source: Mapped[str] = mapped_column(String(128), nullable=False)
    date_from: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    date_to: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    total_flows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_threats: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    generated_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)


class SystemSetting(Base):
    """Persistent application configuration key-value pairs."""

    __tablename__ = "system_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    key: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
