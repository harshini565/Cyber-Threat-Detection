import base64
import io
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from sqlalchemy.orm import Session

from .config import settings
from .crypto_engine import (
    compute_sha256_bytes,
    generate_keypair,
    sign_document_digest,
    verify_document_digest,
)
from .models import Document, KeyPair, SecurityAlert, SecurityEvent, User, VerificationLog
from .security import encrypt_private_key, hash_password
from .threat_pipeline import run_threat_assessment


def _build_sample_pdf(title: str, body_lines: list[str]) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.setTitle(title)
    c.setFont("Helvetica-Bold", 16)
    c.drawString(60, 740, "QUANTUMSHIELD PROTECTED DOCUMENT")
    c.setFont("Helvetica-Bold", 13)
    c.drawString(60, 712, title)
    c.setFont("Helvetica", 10)
    y = 678
    for line in body_lines:
        c.drawString(60, y, line)
        y -= 18
    c.showPage()
    c.save()
    return buf.getvalue()


def seed_initial_data(db: Session) -> None:
    """Seeds sample users, encrypted Ed25519 & ML-DSA-65 keys, real PDF documents,
    verification logs, ML+QUBO security events, and alerts if database is empty.
    """
    if db.query(User).count() > 0:
        return

    now = datetime.now(timezone.utc)

    admin = User(
        full_name="Dr. Aarav Sharma",
        email="admin@quantumshield.io",
        password_hash=hash_password("Admin@123"),
        role="admin",
        is_active=True,
        last_known_ip="10.24.1.10",
        last_login_at=now - timedelta(hours=2),
    )
    analyst = User(
        full_name="Priya Nair",
        email="analyst@quantumshield.io",
        password_hash=hash_password("User@123"),
        role="user",
        is_active=True,
        last_known_ip="10.24.4.42",
        last_login_at=now - timedelta(hours=1),
    )
    officer = User(
        full_name="Rohan Verma",
        email="ops@quantumshield.io",
        password_hash=hash_password("User@123"),
        role="user",
        is_active=True,
        last_known_ip="10.24.7.19",
        last_login_at=now - timedelta(days=1),
    )
    db.add_all([admin, analyst, officer])
    db.flush()

    def make_key(user: User, alg: str, label: str) -> KeyPair:
        pk, sk, fp = generate_keypair(alg)
        kp = KeyPair(
            user_id=user.id,
            algorithm=alg,
            label=label,
            public_key_b64=base64.b64encode(pk).decode("ascii"),
            key_fingerprint=fp,
            encrypted_private_key=encrypt_private_key(sk, user.id),
            public_key_size_bytes=len(pk),
            is_active=True,
        )
        db.add(kp)
        db.flush()
        return kp, sk

    admin_pq_key, admin_pq_sk = make_key(admin, "ML-DSA-65", "SOC Root ML-DSA-65 Key")
    analyst_pq_key, analyst_pq_sk = make_key(analyst, "ML-DSA-65", "Analyst FIPS-204 PQC Key")
    analyst_ed_key, analyst_ed_sk = make_key(analyst, "Ed25519", "Analyst Classical Ed25519 Key")
    officer_ed_key, officer_ed_sk = make_key(officer, "Ed25519", "Compliance Ed25519 Key")

    sample_specs = [
        {
            "owner": analyst,
            "filename": "Defense_ZeroTrust_Architecture_2026.pdf",
            "title": "Defense Zero-Trust Architecture Specification",
            "lines": [
                "Classification: CONFIDENTIAL // SIH CYBERSECURITY TRACK",
                "Cryptographic Baseline: NIST FIPS 204 ML-DSA-65 + SHA-256",
                "This document defines post-quantum signature mandates for critical nodes.",
            ],
            "key": analyst_pq_key,
            "sk": analyst_pq_sk,
            "verify": True,
            "tamper": False,
            "days_ago": 3,
        },
        {
            "owner": analyst,
            "filename": "Financial_Settlement_Ledger_Q4.pdf",
            "title": "Quarterly Interbank Settlement Audit",
            "lines": [
                "Audit Scope: Payment Gateway Digital Signatures",
                "Classical Ed25519 verification paired with QUBO threat scoring.",
                "Status: Baseline sealed before external audit transmission.",
            ],
            "key": analyst_ed_key,
            "sk": analyst_ed_sk,
            "verify": True,
            "tamper": False,
            "days_ago": 2,
        },
        {
            "owner": analyst,
            "filename": "Vendor_SLA_Procurement_Contract.pdf",
            "title": "Vendor SLA Procurement Agreement (Tamper Demo)",
            "lines": [
                "Contract Value: INR 4,80,00,000",
                "Authorized Signatory: Priya Nair, Security Analyst",
                "Note: Tampered copy detected by QuantumShield SHA-256 + QUBO engine.",
            ],
            "key": analyst_pq_key,
            "sk": analyst_pq_sk,
            "verify": True,
            "tamper": True,
            "days_ago": 1,
        },
        {
            "owner": admin,
            "filename": "National_PKI_PostQuantum_Roadmap.pdf",
            "title": "National PKI Post-Quantum Migration Roadmap",
            "lines": [
                "Target Standard: ML-DSA-65 (NIST FIPS 204)",
                "Quantum Threat Horizon: Store-Now-Decrypt-Later Mitigation",
                "Approved by SOC Administration.",
            ],
            "key": admin_pq_key,
            "sk": admin_pq_sk,
            "verify": True,
            "tamper": False,
            "days_ago": 4,
        },
        {
            "owner": officer,
            "filename": "Pending_Compliance_Attestation.pdf",
            "title": "ISO 27001 Annual Compliance Attestation",
            "lines": [
                "Draft awaiting cryptographic signature.",
                "Upload verified via pypdf integrity check.",
            ],
            "key": None,
            "sk": None,
            "verify": False,
            "tamper": False,
            "days_ago": 0,
        },
    ]

    for spec in sample_specs:
        pdf_bytes = _build_sample_pdf(spec["title"], spec["lines"])
        baseline_hash = compute_sha256_bytes(pdf_bytes)
        safe_name = f"{uuid.uuid4().hex}_{spec['filename']}"
        dest = Path(settings.STORAGE_DIR) / safe_name

        actual_bytes = pdf_bytes
        if spec["tamper"]:
            actual_bytes = pdf_bytes + b"\n% UNAUTHORIZED_AMOUNT_MODIFICATION_INJECTED\n"
        dest.write_bytes(actual_bytes)
        actual_hash = compute_sha256_bytes(actual_bytes)

        created_ts = now - timedelta(days=spec["days_ago"], hours=2)
        doc = Document(
            owner_id=spec["owner"].id,
            filename=safe_name,
            original_filename=spec["filename"],
            file_path=str(dest),
            file_size_bytes=len(actual_bytes),
            page_count=1,
            sha256_hash=actual_hash,
            baseline_sha256_hash=baseline_hash,
            status="Unsigned",
            risk_level="Safe",
            threat_score=5.0,
            created_at=created_ts,
            updated_at=created_ts,
        )

        if spec["key"] is not None:
            sig_b64, sign_ms = sign_document_digest(spec["key"].algorithm, spec["sk"], baseline_hash)
            doc.signature_algorithm = spec["key"].algorithm
            doc.signature_b64 = sig_b64
            doc.key_pair_id = spec["key"].id
            doc.signed_by_id = spec["owner"].id
            doc.signed_at = created_ts + timedelta(minutes=10)
            doc.status = "Signed"

        db.add(doc)
        db.flush()

        if spec["verify"] and doc.signature_b64:
            sig_valid, ver_ms = verify_document_digest(
                doc.signature_algorithm,
                spec["key"].public_key_b64,
                doc.signature_b64,
                actual_hash,
            )
            hash_match = actual_hash == baseline_hash
            verdict = "Tampered" if not hash_match else ("Verified" if sig_valid else "Invalid Signature")

            assessment = run_threat_assessment(
                db=db,
                event_type="TAMPER_DETECTED" if not hash_match else "VERIFICATION_PASSED",
                user=spec["owner"],
                document_id=doc.id,
                ip_address=spec["owner"].last_known_ip,
                hash_mismatch=not hash_match,
                signature_invalid=not sig_valid,
                algorithm_type=doc.signature_algorithm,
                file_size_kb=max(1.0, len(actual_bytes) / 1024.0),
                latency_ms=ver_ms,
                alert_title=f"Tampered Contract Detected: {doc.original_filename}" if not hash_match else None,
                force_alert=not hash_match,
                details={"seeded": True, "verdict": verdict},
            )
            assessment["event"].created_at = created_ts + timedelta(minutes=25)
            if assessment["alert"]:
                assessment["alert"].created_at = created_ts + timedelta(minutes=25)

            log = VerificationLog(
                document_id=doc.id,
                user_id=spec["owner"].id,
                algorithm=doc.signature_algorithm,
                sha256_expected=baseline_hash,
                sha256_actual=actual_hash,
                hash_match=hash_match,
                signature_valid=sig_valid,
                verdict=verdict,
                risk_level=assessment["qubo"]["risk_level"],
                threat_score=assessment["qubo"]["threat_score"],
                qubo_energy=assessment["qubo"]["qubo_energy"],
                ml_rf_probability=assessment["ml"]["rf_threat_probability"],
                ml_if_anomaly_score=assessment["ml"]["if_anomaly_score"],
                verification_source="stored",
                latency_ms=ver_ms,
                ip_address=spec["owner"].last_known_ip,
                created_at=created_ts + timedelta(minutes=25),
            )
            db.add(log)

            doc.status = verdict
            doc.risk_level = assessment["qubo"]["risk_level"]
            doc.threat_score = assessment["qubo"]["threat_score"]
            if verdict == "Tampered":
                doc.is_locked = True

    # Seed one Suspicious off-hours / new-IP activity event for analyst & one Safe event for admin
    susp_assessment = run_threat_assessment(
        db=db,
        event_type="LOGIN_SUSPICIOUS_CONTEXT",
        user=analyst,
        ip_address="185.220.101.44",
        algorithm_type="Ed25519",
        telemetry_override={
            "failed_attempts_1h": 3,
            "request_rate_per_min": 14.0,
            "hour_of_day": 2,
            "is_off_hours": 1,
            "is_new_ip": True,
        },
        alert_title="Suspicious Off-Hours Access from Unrecognized IP",
        alert_message=(
            "User analyst@quantumshield.io authenticated at 02:00 UTC from a new external IP "
            "after 3 failed login attempts. QUBO + ML scored this session as Suspicious."
        ),
        force_alert=True,
        details={"seeded": True, "geo_note": "Unrecognized ASN"},
    )
    susp_assessment["event"].created_at = now - timedelta(hours=6)
    if susp_assessment["alert"]:
        susp_assessment["alert"].created_at = now - timedelta(hours=6)

    safe_admin_ev = run_threat_assessment(
        db=db,
        event_type="SYSTEM_ML_BASELINE_CHECK",
        user=admin,
        ip_address=admin.last_known_ip,
        algorithm_type="ML-DSA-65",
        telemetry_override={
            "failed_attempts_1h": 0,
            "request_rate_per_min": 2.0,
            "hour_of_day": 11,
            "is_off_hours": 0,
            "is_new_ip": False,
        },
        details={"seeded": True},
    )
    safe_admin_ev["event"].created_at = now - timedelta(days=5)

    db.commit()
