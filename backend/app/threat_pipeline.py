from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from .ml_engine import ml_engine
from .models import SecurityAlert, SecurityEvent, User
from .qubo_engine import evaluate_quantum_threat_score


def compute_recent_telemetry(
    db: Session,
    user: Optional[User],
    ip_address: Optional[str],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    one_hour_ago = now - timedelta(hours=1)
    one_min_ago = now - timedelta(minutes=1)

    failed_attempts_1h = 0
    request_rate_per_min = 1.0
    is_new_ip = False

    if user is not None:
        failed_attempts_1h = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.user_id == user.id,
                SecurityEvent.event_type.in_(["LOGIN_FAILED", "TAMPER_DETECTED", "INVALID_SIGNATURE"]),
                SecurityEvent.created_at >= one_hour_ago,
            )
            .count()
        )
        recent_count = (
            db.query(SecurityEvent)
            .filter(
                SecurityEvent.user_id == user.id,
                SecurityEvent.created_at >= one_min_ago,
            )
            .count()
        )
        request_rate_per_min = float(max(1, recent_count + 1))
        if ip_address and user.last_known_ip and user.last_known_ip != ip_address:
            is_new_ip = True

    hour_of_day = now.hour
    is_off_hours = 1 if (hour_of_day < 6 or hour_of_day >= 22) else 0

    return {
        "failed_attempts_1h": failed_attempts_1h,
        "request_rate_per_min": request_rate_per_min,
        "hour_of_day": hour_of_day,
        "is_off_hours": is_off_hours,
        "is_new_ip": is_new_ip,
    }


def run_threat_assessment(
    db: Session,
    event_type: str,
    user: Optional[User] = None,
    document_id: Optional[int] = None,
    ip_address: Optional[str] = "127.0.0.1",
    user_agent: Optional[str] = None,
    hash_mismatch: bool = False,
    signature_invalid: bool = False,
    algorithm_type: Optional[str] = "ML-DSA-65",
    file_size_kb: float = 120.0,
    latency_ms: float = 12.0,
    telemetry_override: Optional[Dict[str, Any]] = None,
    alert_title: Optional[str] = None,
    alert_message: Optional[str] = None,
    force_alert: bool = False,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Runs ML (Random Forest + Isolation Forest) and Quantum-Inspired (QUBO + Simulated Annealing),
    persists SecurityEvent in PostgreSQL, and automatically generates SecurityAlert when risky.
    """
    telemetry = compute_recent_telemetry(db, user, ip_address)
    if telemetry_override:
        telemetry.update({k: v for k, v in telemetry_override.items() if v is not None})

    hour_of_day = int(telemetry["hour_of_day"])
    is_off_hours = 1 if (hour_of_day < 6 or hour_of_day >= 22) else int(telemetry.get("is_off_hours", 0))

    features = {
        "failed_attempts_1h": int(telemetry["failed_attempts_1h"]),
        "request_rate_per_min": float(telemetry["request_rate_per_min"]),
        "hour_of_day": hour_of_day,
        "is_off_hours": is_off_hours,
        "is_new_ip": 1 if telemetry["is_new_ip"] else 0,
        "hash_mismatch": 1 if hash_mismatch else 0,
        "signature_invalid": 1 if signature_invalid else 0,
        "is_post_quantum": 1 if algorithm_type == "ML-DSA-65" else 0,
        "file_size_kb": float(file_size_kb),
        "latency_ms": float(latency_ms),
    }

    ml_result = ml_engine.predict(features)

    qubo_signals = {
        **features,
        "rf_threat_probability": ml_result["rf_threat_probability"],
        "if_anomaly_score": ml_result["if_anomaly_score"],
        "algorithm_type": algorithm_type,
    }
    qubo_result = evaluate_quantum_threat_score(qubo_signals)

    merged_details = dict(details or {})
    merged_details.update({
        "ml": ml_result,
        "qubo_matrix": qubo_result["qubo_matrix"],
        "qubo_variables": qubo_result["qubo_variables"],
        "evidence_vector": qubo_result["evidence_vector"],
        "annealing_trace": qubo_result["annealing_trace"],
        "sa_metadata": qubo_result["sa_metadata"],
    })

    event = SecurityEvent(
        user_id=user.id if user else None,
        document_id=document_id,
        event_type=event_type,
        ip_address=ip_address,
        user_agent=user_agent,
        request_rate_per_min=float(features["request_rate_per_min"]),
        failed_attempts_1h=int(features["failed_attempts_1h"]),
        hour_of_day=hour_of_day,
        is_new_ip=bool(features["is_new_ip"]),
        hash_mismatch=bool(hash_mismatch),
        signature_invalid=bool(signature_invalid),
        algorithm_type=algorithm_type,
        ml_rf_prob=ml_result["rf_threat_probability"],
        ml_if_score=ml_result["if_anomaly_score"],
        qubo_score=qubo_result["threat_score"],
        qubo_energy=qubo_result["qubo_energy"],
        risk_level=qubo_result["risk_level"],
        active_qubo_indicators=qubo_result["active_indicators"],
        recommended_actions=qubo_result["recommended_actions"],
        details_json=merged_details,
    )
    db.add(event)
    db.flush()

    created_alert = None
    if force_alert or qubo_result["risk_level"] in ("Suspicious", "High Risk"):
        severity = (
            "Critical"
            if (qubo_result["threat_score"] >= 85.0 or (hash_mismatch and signature_invalid))
            else ("High" if qubo_result["risk_level"] == "High Risk" else "Medium")
        )
        default_title = alert_title or f"{qubo_result['risk_level']} Threat Detected: {event_type.replace('_', ' ').title()}"
        default_msg = alert_message or (
            f"Threat Score {qubo_result['threat_score']}/100 ({qubo_result['risk_level']}). "
            f"RF Prob={ml_result['rf_threat_probability']:.2f}, IF Anomaly={ml_result['if_anomaly_score']:.2f}, "
            f"QUBO Energy={qubo_result['qubo_energy']:.3f}. "
            f"Indicators: {', '.join(qubo_result['active_indicators']) or 'Behavioral Anomaly'}."
        )
        created_alert = SecurityAlert(
            event_id=event.id,
            document_id=document_id,
            user_id=user.id if user else None,
            title=default_title,
            message=default_msg,
            severity=severity,
            risk_level=qubo_result["risk_level"],
            threat_score=qubo_result["threat_score"],
            status="Open",
        )
        db.add(created_alert)
        db.flush()

    return {
        "event": event,
        "alert": created_alert,
        "ml": ml_result,
        "qubo": qubo_result,
    }
