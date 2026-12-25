"""Real reporting engine: Daily, Weekly, Monthly, CSV & PDF exports persisted to DB."""

from __future__ import annotations

import csv
import io
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.models import MLModel, ModelMetric, NetworkFlow, Report, Threat


def _period_range(period: str) -> Tuple[Optional[datetime], datetime, str]:
    now = datetime.now(timezone.utc)
    if period == "daily":
        return now - timedelta(days=1), now, "Daily Report (Last 24 Hours)"
    if period == "weekly":
        return now - timedelta(days=7), now, "Weekly Report (Last 7 Days)"
    if period == "monthly":
        return now - timedelta(days=30), now, "Monthly Report (Last 30 Days)"
    return None, now, "All Recorded Data"


def build_report_summary(db: Session, period: str = "weekly") -> Dict[str, Any]:
    date_from, date_to, label = _period_range(period)

    flow_q = db.query(NetworkFlow)
    threat_q = db.query(Threat)
    if date_from is not None:
        flow_q = flow_q.filter(NetworkFlow.timestamp >= date_from, NetworkFlow.timestamp <= date_to)
        threat_q = threat_q.filter(Threat.detected_at >= date_from, Threat.detected_at <= date_to)

    total_flows = flow_q.count()
    benign_flows = flow_q.filter(
        NetworkFlow.predicted_category == "Benign", NetworkFlow.is_anomaly.is_(False)
    ).count()
    suspicious_flows = flow_q.filter(
        (NetworkFlow.predicted_category.isnot(None) & (NetworkFlow.predicted_category != "Benign"))
        | (NetworkFlow.is_anomaly.is_(True))
    ).count()
    unclassified_flows = flow_q.filter(NetworkFlow.predicted_category.is_(None)).count()
    anomalies_count = flow_q.filter(NetworkFlow.is_anomaly.is_(True)).count()

    sources = sorted({r[0] for r in flow_q.with_entities(NetworkFlow.source).distinct().all()})
    data_source = ", ".join(sources) if sources else "No recorded data in selected period"

    threats = threat_q.order_by(Threat.detected_at.desc()).all()
    severity_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    status_counts = {"Open": 0, "Investigating": 0, "Resolved": 0}
    category_counts: Dict[str, int] = {}
    top_sources: Dict[str, int] = {}

    for t in threats:
        severity_counts[t.severity] = severity_counts.get(t.severity, 0) + 1
        status_counts[t.status] = status_counts.get(t.status, 0) + 1
        category_counts[t.predicted_category] = category_counts.get(t.predicted_category, 0) + 1
        top_sources[t.src_ip] = top_sources.get(t.src_ip, 0) + 1

    active_model = (
        db.query(MLModel).filter(MLModel.is_active.is_(True)).order_by(MLModel.trained_at.desc()).first()
    )
    model_metric = (
        db.query(ModelMetric).filter(ModelMetric.ml_model_id == active_model.id).first()
        if active_model
        else None
    )

    return {
        "period": period,
        "period_label": label,
        "date_from": date_from.isoformat() if date_from else None,
        "date_to": date_to.isoformat(),
        "data_source": data_source,
        "total_flows": total_flows,
        "benign_flows": benign_flows,
        "suspicious_flows": suspicious_flows,
        "unclassified_flows": unclassified_flows,
        "anomalies_detected": anomalies_count,
        "total_threats": len(threats),
        "severity_counts": severity_counts,
        "status_counts": status_counts,
        "category_counts": [
            {"category": k, "count": v}
            for k, v in sorted(category_counts.items(), key=lambda x: x[1], reverse=True)
        ],
        "top_source_ips": [
            {"ip": k, "count": v}
            for k, v in sorted(top_sources.items(), key=lambda x: x[1], reverse=True)[:10]
        ],
        "model_status": "trained" if active_model else "untrained",
        "model_version": active_model.version if active_model else None,
        "model_dataset": active_model.dataset_name if active_model else None,
        "model_accuracy": model_metric.accuracy if model_metric else None,
        "model_f1_macro": model_metric.f1_macro if model_metric else None,
        "threats": threats,
    }


def _render_csv(summary: Dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["# AI Sentinel Security Report"])
    writer.writerow(["# Period", summary["period_label"]])
    writer.writerow(["# Date From (UTC)", summary["date_from"] or "All"])
    writer.writerow(["# Date To (UTC)", summary["date_to"]])
    writer.writerow(["# Data Source", summary["data_source"]])
    writer.writerow(["# Active Model", summary["model_version"] or "Model not trained"])
    writer.writerow([])
    writer.writerow(
        [
            "Threat ID",
            "Flow ID",
            "Predicted Category",
            "Detection Type",
            "Severity",
            "Status",
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol",
            "Model Version",
            "Prediction Confidence",
            "Anomaly Flag",
            "Anomaly Score",
            "Data Source",
            "Detected At (UTC)",
        ]
    )
    for t in summary["threats"]:
        writer.writerow(
            [
                t.threat_code,
                t.flow_id or "",
                t.predicted_category,
                t.detection_type,
                t.severity,
                t.status,
                t.src_ip,
                t.src_port,
                t.dst_ip,
                t.dst_port,
                t.protocol,
                t.model_version,
                f"{t.prediction_confidence:.4f}" if t.prediction_confidence is not None else "",
                "Yes" if t.is_anomaly else "No",
                f"{t.anomaly_score:.5f}" if t.anomaly_score is not None else "",
                t.source,
                t.detected_at.isoformat(),
            ]
        )
    return buf.getvalue().encode("utf-8")


def _render_pdf(summary: Dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"AI Sentinel - {summary['period_label']}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "Title", parent=styles["Heading1"], fontSize=18, textColor=colors.HexColor("#080B12"), spaceAfter=4
    )
    meta_style = ParagraphStyle(
        "Meta", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#475569"), spaceAfter=10
    )
    h2_style = ParagraphStyle(
        "H2", parent=styles["Heading2"], fontSize=12, textColor=colors.HexColor("#0D1320"), spaceBefore=12, spaceAfter=6
    )

    story: List[Any] = [
        Paragraph("AI SENTINEL — Security Operations Report", title_style),
        Paragraph(
            f"Period: {summary['period_label']}<br/>"
            f"Range (UTC): {summary['date_from'] or 'Beginning'} to {summary['date_to']}<br/>"
            f"Data Source: {summary['data_source']}<br/>"
            f"Model Status: {('v' + summary['model_version'] + ' (' + (summary['model_dataset'] or '') + ')') if summary['model_version'] else 'Model not trained'}",
            meta_style,
        ),
        Paragraph("1. Network & Threat Summary", h2_style),
    ]

    kpi = [
        ["Metric", "Count", "Metric", "Count"],
        ["Total Observed Flows", str(summary["total_flows"]), "Potential Threat Alerts", str(summary["total_threats"])],
        ["Normal Classified Flows", str(summary["benign_flows"]), "Suspicious Classified Flows", str(summary["suspicious_flows"])],
        ["Unclassified Flows", str(summary["unclassified_flows"]), "Anomaly Flags (IF)", str(summary["anomalies_detected"])],
        ["Critical Alerts", str(summary["severity_counts"]["Critical"]), "High Alerts", str(summary["severity_counts"]["High"])],
    ]
    tbl = Table(kpi, colWidths=[2.0 * inch, 1.0 * inch, 2.1 * inch, 1.0 * inch])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0D1320")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(tbl)

    story.append(Paragraph("2. Model Evaluation Snapshot", h2_style))
    if summary["model_version"]:
        m_txt = (
            f"Active Version: v{summary['model_version']} | Dataset: {summary['model_dataset']} | "
            f"Held-out Accuracy: {summary['model_accuracy'] * 100:.2f}% | "
            f"Macro F1: {summary['model_f1_macro'] * 100:.2f}%."
        )
    else:
        m_txt = "Model not trained. No evaluation metrics available."
    story.append(Paragraph(m_txt, meta_style))

    story.append(Paragraph("3. Alert Records (Up to 30 Most Recent)", h2_style))
    rows = [["Threat ID", "Category", "Severity", "Source IP", "Dest IP", "Conf.", "Status"]]
    for t in summary["threats"][:30]:
        conf = f"{t.prediction_confidence * 100:.1f}%" if t.prediction_confidence is not None else "N/A"
        rows.append([t.threat_code, t.predicted_category, t.severity, t.src_ip, t.dst_ip, conf, t.status])
    if len(rows) == 1:
        rows.append(["-", "No threats detected in the selected period", "-", "-", "-", "-", "-"])

    th_tbl = Table(
        rows,
        colWidths=[0.95 * inch, 1.15 * inch, 0.7 * inch, 1.1 * inch, 1.1 * inch, 0.6 * inch, 0.8 * inch],
    )
    th_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0284C7")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.6),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(th_tbl)
    story.append(Spacer(1, 12))
    story.append(
        Paragraph(
            "Disclaimer: All metrics reflect actual database records and genuine model evaluations. "
            "ML classifications are probabilistic indicators and do not constitute confirmed attacks without analyst verification.",
            ParagraphStyle("Foot", parent=styles["Normal"], fontSize=7.5, textColor=colors.HexColor("#64748B")),
        )
    )
    doc.build(story)
    return buf.getvalue()


def generate_and_persist_report(
    db: Session,
    period: str,
    fmt: str,
    generated_by: str,
) -> Tuple[Report, bytes]:
    summary = build_report_summary(db, period=period)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_code = f"RPT-{uuid.uuid4().hex[:8].upper()}"

    if fmt == "pdf":
        data = _render_pdf(summary)
        filename = f"ai_sentinel_{period}_{stamp}.pdf"
    else:
        data = _render_csv(summary)
        filename = f"ai_sentinel_{period}_{stamp}.csv"

    file_path = (settings.REPORTS_DIR / filename).resolve()
    file_path.write_bytes(data)

    date_from = (
        datetime.fromisoformat(summary["date_from"]) if summary["date_from"] else None
    )
    date_to = datetime.fromisoformat(summary["date_to"])

    rec = Report(
        report_code=report_code,
        period=period,
        format=fmt,
        data_source=summary["data_source"][:128],
        date_from=date_from,
        date_to=date_to,
        total_flows=summary["total_flows"],
        total_threats=summary["total_threats"],
        file_path=str(file_path),
        filename=filename,
        generated_by=generated_by,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec, data
