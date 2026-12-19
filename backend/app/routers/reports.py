import csv
import io
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from ..database import get_db
from ..ml_engine import ml_engine
from ..models import Document, SecurityAlert, SecurityEvent, User, VerificationLog
from ..security import get_current_user, require_admin

router = APIRouter(prefix="/api/reports", tags=["Analytics & Reports"])


@router.get("/verification-history")
def get_verification_history(
    scope: str = Query(default="mine", pattern="^(mine|all)$"),
    verdict: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(VerificationLog)
    if not (scope == "all" and current_user.role == "admin"):
        q = q.filter(VerificationLog.user_id == current_user.id)
    if verdict:
        q = q.filter(VerificationLog.verdict == verdict)
    logs = q.order_by(VerificationLog.created_at.desc()).limit(limit).all()

    user_cache = {u.id: u.email for u in db.query(User.id, User.email).all()}
    doc_cache = {d.id: d.original_filename for d in db.query(Document.id, Document.original_filename).all()}

    return [
        {
            "id": l.id,
            "document_id": l.document_id,
            "document_name": doc_cache.get(l.document_id, f"Doc #{l.document_id}"),
            "user_email": user_cache.get(l.user_id, "System"),
            "algorithm": l.algorithm,
            "verdict": l.verdict,
            "hash_match": l.hash_match,
            "signature_valid": l.signature_valid,
            "sha256_expected": l.sha256_expected,
            "sha256_actual": l.sha256_actual,
            "risk_level": l.risk_level,
            "threat_score": l.threat_score,
            "qubo_energy": l.qubo_energy,
            "ml_rf_probability": l.ml_rf_probability,
            "ml_if_anomaly_score": l.ml_if_anomaly_score,
            "verification_source": l.verification_source,
            "latency_ms": l.latency_ms,
            "created_at": l.created_at,
        }
        for l in logs
    ]


@router.get("/ml-metrics")
def get_ml_metrics(current_user: User = Depends(get_current_user)):
    return ml_engine.metrics


@router.post("/ml-retrain")
def retrain_ml_models(admin: User = Depends(require_admin)):
    metrics = ml_engine.train_and_save(seed=42)
    return {"status": "retrained", "metrics": metrics}


@router.get("/export/csv")
def export_csv_report(
    scope: str = Query(default="all", pattern="^(mine|all)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(VerificationLog)
    if not (scope == "all" and current_user.role == "admin"):
        q = q.filter(VerificationLog.user_id == current_user.id)
    logs = q.order_by(VerificationLog.created_at.desc()).limit(500).all()

    doc_cache = {d.id: d.original_filename for d in db.query(Document.id, Document.original_filename).all()}
    user_cache = {u.id: u.email for u in db.query(User.id, User.email).all()}

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Log ID",
        "Timestamp (UTC)",
        "User",
        "Document",
        "Algorithm",
        "Verdict",
        "SHA256 Match",
        "Signature Valid",
        "Risk Level",
        "QUBO Threat Score",
        "QUBO Energy",
        "RF Prob",
        "IF Anomaly",
        "Latency (ms)",
    ])
    for l in logs:
        writer.writerow([
            l.id,
            l.created_at.isoformat(),
            user_cache.get(l.user_id, "System"),
            doc_cache.get(l.document_id, f"Doc #{l.document_id}"),
            l.algorithm or "N/A",
            l.verdict,
            l.hash_match,
            l.signature_valid,
            l.risk_level,
            l.threat_score,
            l.qubo_energy,
            l.ml_rf_probability,
            l.ml_if_anomaly_score,
            l.latency_ms,
        ])

    buf.seek(0)
    filename = f"quantumshield_audit_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/export/pdf")
def export_pdf_report(
    scope: str = Query(default="all", pattern="^(mine|all)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    is_admin_all = scope == "all" and current_user.role == "admin"
    doc_q = db.query(Document)
    log_q = db.query(VerificationLog)
    alert_q = db.query(SecurityAlert)
    if not is_admin_all:
        doc_q = doc_q.filter(Document.owner_id == current_user.id)
        log_q = log_q.filter(VerificationLog.user_id == current_user.id)
        alert_q = alert_q.filter(SecurityAlert.user_id == current_user.id)

    docs = doc_q.all()
    logs = log_q.order_by(VerificationLog.created_at.desc()).limit(20).all()
    alerts = alert_q.order_by(SecurityAlert.created_at.desc()).limit(15).all()
    doc_cache = {d.id: d.original_filename for d in docs}

    pdf_buf = io.BytesIO()
    doc_pdf = SimpleDocTemplate(pdf_buf, pagesize=letter, title="QuantumShield Security Audit Report")
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("QuantumShield - Cyber Threat & Digital Signature Security Report", styles["Title"]))
    elements.append(
        Paragraph(
            f"Generated UTC: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} | "
            f"Requested By: {current_user.email} ({current_user.role.upper()})",
            styles["Normal"],
        )
    )
    elements.append(Spacer(1, 14))

    summary_data = [
        ["Metric", "Value"],
        ["Total Protected Documents", str(len(docs))],
        ["ML-DSA-65 Signed Documents", str(sum(1 for d in docs if d.signature_algorithm == "ML-DSA-65"))],
        ["Ed25519 Signed Documents", str(sum(1 for d in docs if d.signature_algorithm == "Ed25519"))],
        ["Tampered / Invalid Documents", str(sum(1 for d in docs if d.status in ("Tampered", "Invalid Signature")))],
        ["Total Open Security Alerts", str(sum(1 for a in alerts if a.status == "Open"))],
        [
            "Random Forest Accuracy / F1",
            f"{ml_engine.metrics.get('random_forest', {}).get('accuracy', 0):.2%} / "
            f"{ml_engine.metrics.get('random_forest', {}).get('f1_weighted', 0):.2%}",
        ],
    ]
    t_sum = Table(summary_data, colWidths=[240, 240])
    t_sum.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.HexColor("#eef2ff")]),
        ])
    )
    elements.append(t_sum)
    elements.append(Spacer(1, 16))

    elements.append(Paragraph("Recent Verification & Tampering Audit Logs", styles["Heading2"]))
    ver_rows = [["ID", "Document", "Algorithm", "Verdict", "Risk", "Score"]]
    for l in logs[:12]:
        ver_rows.append([
            str(l.id),
            (doc_cache.get(l.document_id, f"Doc #{l.document_id}"))[:26],
            l.algorithm or "N/A",
            l.verdict,
            l.risk_level,
            f"{l.threat_score:.1f}",
        ])
    t_ver = Table(ver_rows, colWidths=[35, 175, 80, 95, 70, 50])
    t_ver.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ])
    )
    elements.append(t_ver)
    elements.append(Spacer(1, 16))

    elements.append(Paragraph("Recent Security Alerts", styles["Heading2"]))
    alert_rows = [["ID", "Title", "Severity", "Risk", "Score", "Status"]]
    for a in alerts[:10]:
        alert_rows.append([
            str(a.id),
            a.title[:34],
            a.severity,
            a.risk_level,
            f"{a.threat_score:.1f}",
            a.status,
        ])
    t_alt = Table(alert_rows, colWidths=[35, 200, 65, 70, 50, 85])
    t_alt.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7f1d1d")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ])
    )
    elements.append(t_alt)

    doc_pdf.build(elements)
    pdf_buf.seek(0)
    filename = f"quantumshield_security_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.pdf"
    return StreamingResponse(
        pdf_buf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
