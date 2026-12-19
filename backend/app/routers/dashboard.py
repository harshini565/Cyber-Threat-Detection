from collections import defaultdict
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..ml_engine import ml_engine
from ..models import Document, KeyPair, SecurityAlert, SecurityEvent, User, VerificationLog
from ..security import get_current_user, require_admin

router = APIRouter(prefix="/api/dashboard", tags=["Dashboards"])


@router.get("/user")
def user_dashboard(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    docs = (
        db.query(Document)
        .filter(Document.owner_id == current_user.id)
        .order_by(Document.created_at.desc())
        .all()
    )
    keys = (
        db.query(KeyPair)
        .filter(KeyPair.user_id == current_user.id, KeyPair.is_active == True)
        .all()
    )
    alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.user_id == current_user.id)
        .order_by(SecurityAlert.created_at.desc())
        .limit(10)
        .all()
    )
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.user_id == current_user.id)
        .order_by(SecurityEvent.created_at.desc())
        .limit(12)
        .all()
    )
    logs = (
        db.query(VerificationLog)
        .filter(VerificationLog.user_id == current_user.id)
        .order_by(VerificationLog.created_at.desc())
        .limit(10)
        .all()
    )

    signed_docs = [d for d in docs if d.signature_algorithm]
    verified_count = sum(1 for d in docs if d.status == "Verified")
    tampered_count = sum(1 for d in docs if d.status in ("Tampered", "Invalid Signature"))
    mldsa_docs = sum(1 for d in docs if d.signature_algorithm == "ML-DSA-65")
    ed25519_docs = sum(1 for d in docs if d.signature_algorithm == "Ed25519")
    open_alerts = sum(1 for a in alerts if a.status == "Open")
    avg_threat = round(sum(e.qubo_score for e in events) / len(events), 2) if events else 8.0

    risk_dist = {"Safe": 0, "Suspicious": 0, "High Risk": 0}
    for e in events:
        if e.risk_level in risk_dist:
            risk_dist[e.risk_level] += 1

    return {
        "kpis": {
            "total_documents": len(docs),
            "signed_documents": len(signed_docs),
            "verified_documents": verified_count,
            "tampered_documents": tampered_count,
            "active_keys": len(keys),
            "mldsa_keys": sum(1 for k in keys if k.algorithm == "ML-DSA-65"),
            "ed25519_keys": sum(1 for k in keys if k.algorithm == "Ed25519"),
            "open_alerts": open_alerts,
            "avg_threat_score": avg_threat,
        },
        "algorithm_breakdown": {
            "ML-DSA-65": mldsa_docs,
            "Ed25519": ed25519_docs,
            "Unsigned": len(docs) - len(signed_docs),
        },
        "risk_distribution": risk_dist,
        "recent_documents": [
            {
                "id": d.id,
                "original_filename": d.original_filename,
                "status": d.status,
                "signature_algorithm": d.signature_algorithm,
                "risk_level": d.risk_level,
                "threat_score": d.threat_score,
                "sha256_hash": d.sha256_hash,
                "created_at": d.created_at,
            }
            for d in docs[:6]
        ],
        "recent_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "risk_level": a.risk_level,
                "threat_score": a.threat_score,
                "status": a.status,
                "created_at": a.created_at,
            }
            for a in alerts[:6]
        ],
        "recent_events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "algorithm_type": e.algorithm_type,
                "qubo_score": e.qubo_score,
                "qubo_energy": e.qubo_energy,
                "ml_rf_prob": e.ml_rf_prob,
                "ml_if_score": e.ml_if_score,
                "risk_level": e.risk_level,
                "created_at": e.created_at,
            }
            for e in events[:8]
        ],
        "recent_verifications": [
            {
                "id": l.id,
                "document_id": l.document_id,
                "algorithm": l.algorithm,
                "verdict": l.verdict,
                "risk_level": l.risk_level,
                "threat_score": l.threat_score,
                "latency_ms": l.latency_ms,
                "created_at": l.created_at,
            }
            for l in logs[:6]
        ],
    }


@router.get("/admin")
def admin_dashboard(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    users = db.query(User).all()
    docs = db.query(Document).all()
    keys = db.query(KeyPair).filter(KeyPair.is_active == True).all()
    logs = db.query(VerificationLog).order_by(VerificationLog.created_at.desc()).all()
    events = db.query(SecurityEvent).order_by(SecurityEvent.created_at.desc()).all()
    alerts = db.query(SecurityAlert).order_by(SecurityAlert.created_at.desc()).all()

    signed_docs = [d for d in docs if d.signature_algorithm]
    mldsa_docs = [d for d in docs if d.signature_algorithm == "ML-DSA-65"]
    ed_docs = [d for d in docs if d.signature_algorithm == "Ed25519"]
    pqc_adoption = round((len(mldsa_docs) / len(signed_docs)) * 100.0, 1) if signed_docs else 0.0

    open_alerts = [a for a in alerts if a.status == "Open"]
    high_risk_events = [e for e in events if e.risk_level == "High Risk"]
    tampered_logs = [l for l in logs if l.verdict in ("Tampered", "Invalid Signature")]

    risk_dist = {"Safe": 0, "Suspicious": 0, "High Risk": 0}
    for e in events:
        if e.risk_level in risk_dist:
            risk_dist[e.risk_level] += 1

    # 7-day timeline
    now = datetime.now(timezone.utc)
    day_buckets = {}
    for offset in range(6, -1, -1):
        day_str = (now - timedelta(days=offset)).strftime("%b %d")
        day_buckets[day_str] = {"Safe": 0, "Suspicious": 0, "High Risk": 0, "avg_score": []}

    for e in events:
        dt = e.created_at
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        key = dt.strftime("%b %d")
        if key in day_buckets:
            if e.risk_level in day_buckets[key]:
                day_buckets[key][e.risk_level] += 1
            day_buckets[key]["avg_score"].append(e.qubo_score)

    timeline = []
    for label, bucket in day_buckets.items():
        scores = bucket["avg_score"]
        timeline.append({
            "date": label,
            "Safe": bucket["Safe"],
            "Suspicious": bucket["Suspicious"],
            "High Risk": bucket["High Risk"],
            "avg_threat_score": round(sum(scores) / len(scores), 1) if scores else 0.0,
        })

    # Crypto algorithm benchmark from real verification logs
    ed_lat = [l.latency_ms for l in logs if l.algorithm == "Ed25519"]
    pq_lat = [l.latency_ms for l in logs if l.algorithm == "ML-DSA-65"]

    user_cache = {u.id: u.email for u in users}
    doc_cache = {d.id: d.original_filename for d in docs}

    return {
        "kpis": {
            "total_users": len(users),
            "active_users": sum(1 for u in users if u.is_active),
            "total_documents": len(docs),
            "signed_documents": len(signed_docs),
            "total_verifications": len(logs),
            "tampered_detections": len(tampered_logs),
            "open_alerts": len(open_alerts),
            "high_risk_events": len(high_risk_events),
            "pqc_adoption_pct": pqc_adoption,
            "active_keys": len(keys),
            "avg_qubo_score": round(sum(e.qubo_score for e in events) / len(events), 2) if events else 0.0,
        },
        "risk_distribution": risk_dist,
        "timeline": timeline,
        "algorithm_comparison": {
            "Ed25519": {
                "signed_documents": len(ed_docs),
                "active_keys": sum(1 for k in keys if k.algorithm == "Ed25519"),
                "avg_verify_ms": round(sum(ed_lat) / len(ed_lat), 2) if ed_lat else 0.8,
                "public_key_bytes": 32,
                "signature_bytes": 64,
                "quantum_resistant": False,
            },
            "ML-DSA-65": {
                "signed_documents": len(mldsa_docs),
                "active_keys": sum(1 for k in keys if k.algorithm == "ML-DSA-65"),
                "avg_verify_ms": round(sum(pq_lat) / len(pq_lat), 2) if pq_lat else 14.2,
                "public_key_bytes": 1952,
                "signature_bytes": 3309,
                "quantum_resistant": True,
            },
        },
        "ml_metrics": ml_engine.metrics,
        "recent_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "message": a.message,
                "severity": a.severity,
                "risk_level": a.risk_level,
                "threat_score": a.threat_score,
                "status": a.status,
                "user_email": user_cache.get(a.user_id, "System"),
                "document_name": doc_cache.get(a.document_id) if a.document_id else None,
                "created_at": a.created_at,
            }
            for a in alerts[:12]
        ],
        "recent_verifications": [
            {
                "id": l.id,
                "document_id": l.document_id,
                "document_name": doc_cache.get(l.document_id, f"Doc #{l.document_id}"),
                "user_email": user_cache.get(l.user_id, "System"),
                "algorithm": l.algorithm,
                "verdict": l.verdict,
                "hash_match": l.hash_match,
                "signature_valid": l.signature_valid,
                "risk_level": l.risk_level,
                "threat_score": l.threat_score,
                "qubo_energy": l.qubo_energy,
                "latency_ms": l.latency_ms,
                "created_at": l.created_at,
            }
            for l in logs[:15]
        ],
    }


@router.get("/live-pulse")
def live_pulse(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Lightweight polling pulse for real-time alert badges and latest threat posture."""
    alert_q = db.query(SecurityAlert).filter(SecurityAlert.status == "Open")
    event_q = db.query(SecurityEvent)
    if current_user.role != "admin":
        alert_q = alert_q.filter(SecurityAlert.user_id == current_user.id)
        event_q = event_q.filter(SecurityEvent.user_id == current_user.id)

    open_alerts_count = alert_q.count()
    latest_alert = alert_q.order_by(SecurityAlert.created_at.desc()).first()
    latest_event = event_q.order_by(SecurityEvent.created_at.desc()).first()

    return {
        "open_alerts_count": open_alerts_count,
        "latest_alert": {
            "id": latest_alert.id,
            "title": latest_alert.title,
            "severity": latest_alert.severity,
            "risk_level": latest_alert.risk_level,
            "threat_score": latest_alert.threat_score,
            "created_at": latest_alert.created_at,
        }
        if latest_alert
        else None,
        "latest_risk_level": latest_event.risk_level if latest_event else "Safe",
        "latest_threat_score": latest_event.qubo_score if latest_event else 5.0,
        "server_time": datetime.now(timezone.utc),
    }
