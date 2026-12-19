from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from ..database import get_db
from ..ml_engine import ml_engine
from ..models import Document, SecurityAlert, SecurityEvent, User
from ..qubo_engine import evaluate_quantum_threat_score
from ..schemas import ActivityAnalyzeRequest
from ..security import get_current_user
from ..threat_pipeline import run_threat_assessment

router = APIRouter(prefix="/api/security", tags=["Security Monitoring & Threat Scoring"])


@router.get("/events")
def list_security_events(
    scope: str = Query(default="mine", pattern="^(mine|all)$"),
    risk_level: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityEvent)
    if not (scope == "all" and current_user.role == "admin"):
        q = q.filter(SecurityEvent.user_id == current_user.id)
    if risk_level:
        q = q.filter(SecurityEvent.risk_level == risk_level)
    events = q.order_by(SecurityEvent.created_at.desc()).limit(limit).all()

    user_cache = {u.id: u.email for u in db.query(User.id, User.email).all()}
    return [
        {
            "id": e.id,
            "user_id": e.user_id,
            "user_email": user_cache.get(e.user_id, "System / Anonymous"),
            "document_id": e.document_id,
            "event_type": e.event_type,
            "ip_address": e.ip_address,
            "request_rate_per_min": e.request_rate_per_min,
            "failed_attempts_1h": e.failed_attempts_1h,
            "hour_of_day": e.hour_of_day,
            "is_new_ip": e.is_new_ip,
            "hash_mismatch": e.hash_mismatch,
            "signature_invalid": e.signature_invalid,
            "algorithm_type": e.algorithm_type,
            "ml_rf_prob": e.ml_rf_prob,
            "ml_if_score": e.ml_if_score,
            "qubo_score": e.qubo_score,
            "qubo_energy": e.qubo_energy,
            "risk_level": e.risk_level,
            "active_qubo_indicators": e.active_qubo_indicators or [],
            "recommended_actions": e.recommended_actions or [],
            "details_json": e.details_json or {},
            "created_at": e.created_at,
        }
        for e in events
    ]


@router.get("/alerts")
def list_security_alerts(
    scope: str = Query(default="mine", pattern="^(mine|all)$"),
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=60, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityAlert)
    if not (scope == "all" and current_user.role == "admin"):
        q = q.filter(SecurityAlert.user_id == current_user.id)
    if status:
        q = q.filter(SecurityAlert.status == status)
    alerts = q.order_by(SecurityAlert.created_at.desc()).limit(limit).all()

    user_cache = {u.id: u.email for u in db.query(User.id, User.email).all()}
    doc_cache = {d.id: d.original_filename for d in db.query(Document.id, Document.original_filename).all()}

    return [
        {
            "id": a.id,
            "event_id": a.event_id,
            "document_id": a.document_id,
            "document_name": doc_cache.get(a.document_id) if a.document_id else None,
            "user_id": a.user_id,
            "user_email": user_cache.get(a.user_id, "System") if a.user_id else "System",
            "title": a.title,
            "message": a.message,
            "severity": a.severity,
            "risk_level": a.risk_level,
            "threat_score": a.threat_score,
            "status": a.status,
            "created_at": a.created_at,
            "updated_at": a.updated_at,
        }
        for a in alerts
    ]


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    if alert.user_id != current_user.id and current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Not authorized to update this alert.")

    alert.status = "Acknowledged"
    alert.acknowledged_by_id = current_user.id
    db.commit()
    db.refresh(alert)
    return {"id": alert.id, "status": alert.status}


@router.post("/alerts/{alert_id}/resolve")
def resolve_alert(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    if alert.user_id != current_user.id and current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Not authorized to resolve this alert.")

    alert.status = "Resolved"
    alert.resolved_by_id = current_user.id
    db.commit()
    db.refresh(alert)
    return {"id": alert.id, "status": alert.status}


@router.post("/analyze-activity")
def analyze_activity(
    payload: ActivityAnalyzeRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Runs live Random Forest + Isolation Forest + QUBO + Simulated Annealing evaluation
    on provided telemetry signals, optionally persisting a SecurityEvent & Alert.
    """
    is_off_hours = 1 if (payload.hour_of_day < 6 or payload.hour_of_day >= 22) else 0
    alg = None if payload.algorithm_type == "None" else payload.algorithm_type

    if payload.persist_event:
        ip = request.client.host if request.client else "127.0.0.1"
        assessment = run_threat_assessment(
            db=db,
            event_type=payload.event_type,
            user=current_user,
            document_id=payload.document_id,
            ip_address=ip,
            user_agent=request.headers.get("user-agent"),
            hash_mismatch=payload.hash_mismatch,
            signature_invalid=payload.signature_invalid,
            algorithm_type=alg,
            file_size_kb=payload.file_size_kb,
            latency_ms=payload.latency_ms,
            telemetry_override={
                "failed_attempts_1h": payload.failed_attempts_1h,
                "request_rate_per_min": payload.request_rate_per_min,
                "hour_of_day": payload.hour_of_day,
                "is_off_hours": is_off_hours,
                "is_new_ip": payload.is_new_ip,
            },
            alert_title=f"Threat Lab Alert: {payload.event_type}",
            details={"source": "threat_lab_interactive"},
        )
        db.commit()
        return {
            "persisted": True,
            "event_id": assessment["event"].id,
            "alert_id": assessment["alert"].id if assessment["alert"] else None,
            "ml": assessment["ml"],
            "qubo": assessment["qubo"],
        }

    features = {
        "failed_attempts_1h": payload.failed_attempts_1h,
        "request_rate_per_min": payload.request_rate_per_min,
        "hour_of_day": payload.hour_of_day,
        "is_off_hours": is_off_hours,
        "is_new_ip": 1 if payload.is_new_ip else 0,
        "hash_mismatch": 1 if payload.hash_mismatch else 0,
        "signature_invalid": 1 if payload.signature_invalid else 0,
        "is_post_quantum": 1 if alg == "ML-DSA-65" else 0,
        "file_size_kb": payload.file_size_kb,
        "latency_ms": payload.latency_ms,
    }
    ml_res = ml_engine.predict(features)
    qubo_res = evaluate_quantum_threat_score({
        **features,
        "rf_threat_probability": ml_res["rf_threat_probability"],
        "if_anomaly_score": ml_res["if_anomaly_score"],
        "algorithm_type": alg,
    })
    return {
        "persisted": False,
        "event_id": None,
        "alert_id": None,
        "ml": ml_res,
        "qubo": qubo_res,
    }
