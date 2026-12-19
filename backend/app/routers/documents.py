import base64
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ..config import settings
from ..crypto_engine import (
    compute_sha256_bytes,
    compute_sha256_file,
    generate_keypair,
    sign_document_digest,
    validate_and_inspect_pdf,
    verify_document_digest,
)
from ..database import get_db
from ..models import Document, KeyPair, User, VerificationLog
from ..schemas import DocumentOut, DocumentSignRequest, VerificationResponse
from ..security import decrypt_private_key, encrypt_private_key, get_current_user
from ..threat_pipeline import run_threat_assessment

router = APIRouter(prefix="/api/documents", tags=["Documents & Signatures"])


def _to_doc_out(doc: Document, db: Session) -> DocumentOut:
    owner = db.query(User).filter(User.id == doc.owner_id).first()
    sig_preview = None
    if doc.signature_b64:
        sig_preview = (
            doc.signature_b64[:28] + "..." + doc.signature_b64[-16:]
            if len(doc.signature_b64) > 48
            else doc.signature_b64
        )
    return DocumentOut(
        id=doc.id,
        owner_id=doc.owner_id,
        owner_name=owner.full_name if owner else None,
        filename=doc.filename,
        original_filename=doc.original_filename,
        file_size_bytes=doc.file_size_bytes,
        page_count=doc.page_count,
        sha256_hash=doc.sha256_hash,
        baseline_sha256_hash=doc.baseline_sha256_hash,
        signature_algorithm=doc.signature_algorithm,
        signature_preview=sig_preview,
        key_pair_id=doc.key_pair_id,
        signed_by_id=doc.signed_by_id,
        signed_at=doc.signed_at,
        status=doc.status,
        risk_level=doc.risk_level,
        threat_score=doc.threat_score,
        is_locked=doc.is_locked,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


def _get_authorized_doc(doc_id: int, current_user: User, db: Session) -> Document:
    doc = db.query(Document).filter(Document.id == doc_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")
    if doc.owner_id != current_user.id and current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied to this document.")
    return doc


@router.get("", response_model=List[DocumentOut])
def list_documents(
    scope: str = Query(default="mine", pattern="^(mine|all)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Document)
    if not (scope == "all" and current_user.role == "admin"):
        q = q.filter(Document.owner_id == current_user.id)
    docs = q.order_by(Document.created_at.desc()).all()
    return [_to_doc_out(d, db) for d in docs]


@router.get("/{doc_id}")
def get_document_detail(
    doc_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = _get_authorized_doc(doc_id, current_user, db)
    logs = (
        db.query(VerificationLog)
        .filter(VerificationLog.document_id == doc.id)
        .order_by(VerificationLog.created_at.desc())
        .limit(25)
        .all()
    )
    return {
        "document": _to_doc_out(doc, db),
        "verification_logs": [
            {
                "id": l.id,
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
        ],
    }


@router.post("/upload", response_model=DocumentOut, status_code=status.HTTP_201_CREATED)
async def upload_pdf_document(
    request: Request,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not file.filename or not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Only PDF files (.pdf) are supported.")

    data = await file.read()
    if len(data) > 25 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="File size exceeds 25 MB limit.")

    try:
        page_count = validate_and_inspect_pdf(data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    sha256_hex = compute_sha256_bytes(data)
    safe_name = f"{uuid.uuid4().hex}_{Path(file.filename).name}"
    dest_path = Path(settings.STORAGE_DIR) / safe_name
    dest_path.write_bytes(data)

    doc = Document(
        owner_id=current_user.id,
        filename=safe_name,
        original_filename=Path(file.filename).name,
        file_path=str(dest_path),
        file_size_bytes=len(data),
        page_count=page_count,
        sha256_hash=sha256_hex,
        baseline_sha256_hash=sha256_hex,
        status="Unsigned",
        risk_level="Safe",
        threat_score=5.0,
    )
    db.add(doc)
    db.flush()

    ip = request.client.host if request.client else "127.0.0.1"
    assessment = run_threat_assessment(
        db=db,
        event_type="DOCUMENT_UPLOADED",
        user=current_user,
        document_id=doc.id,
        ip_address=ip,
        user_agent=request.headers.get("user-agent"),
        algorithm_type="ML-DSA-65",
        file_size_kb=max(1.0, len(data) / 1024.0),
        details={"original_filename": doc.original_filename, "sha256": sha256_hex, "pages": page_count},
    )
    doc.risk_level = assessment["qubo"]["risk_level"]
    doc.threat_score = assessment["qubo"]["threat_score"]
    db.commit()
    db.refresh(doc)
    return _to_doc_out(doc, db)


@router.get("/{doc_id}/download")
def download_document(
    doc_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = _get_authorized_doc(doc_id, current_user, db)
    path = Path(doc.file_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Document file is missing from storage.")
    return FileResponse(
        path=str(path),
        media_type="application/pdf",
        filename=doc.original_filename,
    )


@router.post("/{doc_id}/sign", response_model=DocumentOut)
def sign_document(
    doc_id: int,
    payload: DocumentSignRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = _get_authorized_doc(doc_id, current_user, db)
    if doc.is_locked:
        raise HTTPException(
            status_code=423,
            detail="Document is locked due to prior tampering or high-risk alert.",
        )

    path = Path(doc.file_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Stored PDF file missing.")

    current_disk_hash = compute_sha256_file(path)
    if current_disk_hash != doc.baseline_sha256_hash:
        raise HTTPException(
            status_code=409,
            detail="Cannot sign document: stored file hash no longer matches baseline upload hash (tampering detected).",
        )

    # Select specified key pair or find/create active key pair for requested algorithm
    key_pair: Optional[KeyPair] = None
    if payload.key_pair_id is not None:
        key_pair = db.query(KeyPair).filter(KeyPair.id == payload.key_pair_id).first()
        if not key_pair or (key_pair.user_id != current_user.id and current_user.role != "admin"):
            raise HTTPException(status_code=404, detail="Selected key pair not found.")
        if not key_pair.is_active:
            raise HTTPException(status_code=400, detail="Selected key pair is revoked.")
    else:
        key_pair = (
            db.query(KeyPair)
            .filter(
                KeyPair.user_id == current_user.id,
                KeyPair.algorithm == payload.algorithm,
                KeyPair.is_active == True,
            )
            .order_by(KeyPair.created_at.desc())
            .first()
        )
        if not key_pair:
            pk_bytes, sk_bytes, fp = generate_keypair(payload.algorithm)
            key_pair = KeyPair(
                user_id=current_user.id,
                algorithm=payload.algorithm,
                label=f"Auto {payload.algorithm} Signing Key",
                public_key_b64=base64.b64encode(pk_bytes).decode("ascii"),
                key_fingerprint=fp,
                encrypted_private_key=encrypt_private_key(sk_bytes, current_user.id),
                public_key_size_bytes=len(pk_bytes),
                is_active=True,
            )
            db.add(key_pair)
            db.flush()

    private_key_bytes = decrypt_private_key(key_pair.encrypted_private_key, key_pair.user_id)
    sig_b64, latency_ms = sign_document_digest(
        key_pair.algorithm, private_key_bytes, current_disk_hash
    )
    # Clear reference in memory immediately
    del private_key_bytes

    doc.signature_algorithm = key_pair.algorithm
    doc.signature_b64 = sig_b64
    doc.key_pair_id = key_pair.id
    doc.signed_by_id = current_user.id
    doc.signed_at = datetime.now(timezone.utc)
    doc.sha256_hash = current_disk_hash
    doc.status = "Signed"

    ip = request.client.host if request.client else "127.0.0.1"
    assessment = run_threat_assessment(
        db=db,
        event_type="DOCUMENT_SIGNED",
        user=current_user,
        document_id=doc.id,
        ip_address=ip,
        user_agent=request.headers.get("user-agent"),
        algorithm_type=key_pair.algorithm,
        file_size_kb=max(1.0, doc.file_size_bytes / 1024.0),
        latency_ms=latency_ms,
        details={
            "algorithm": key_pair.algorithm,
            "key_fingerprint": key_pair.key_fingerprint,
            "sha256": current_disk_hash,
            "sign_latency_ms": latency_ms,
        },
    )
    doc.risk_level = assessment["qubo"]["risk_level"]
    doc.threat_score = assessment["qubo"]["threat_score"]
    db.commit()
    db.refresh(doc)
    return _to_doc_out(doc, db)


@router.post("/{doc_id}/verify", response_model=VerificationResponse)
async def verify_document(
    doc_id: int,
    request: Request,
    file: Optional[UploadFile] = File(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = _get_authorized_doc(doc_id, current_user, db)
    if not doc.signature_b64 or not doc.signature_algorithm or not doc.key_pair_id:
        raise HTTPException(
            status_code=400,
            detail="Document has not been signed yet. Sign the document before verifying.",
        )

    key_pair = db.query(KeyPair).filter(KeyPair.id == doc.key_pair_id).first()
    if not key_pair:
        raise HTTPException(status_code=404, detail="Signing public key record not found.")

    if file is not None:
        uploaded_bytes = await file.read()
        if not uploaded_bytes:
            raise HTTPException(status_code=400, detail="Uploaded verification file is empty.")
        sha256_actual = compute_sha256_bytes(uploaded_bytes)
        verification_source = "uploaded_copy"
    else:
        path = Path(doc.file_path)
        if not path.exists():
            raise HTTPException(status_code=404, detail="Stored PDF file missing.")
        sha256_actual = compute_sha256_file(path)
        verification_source = "stored"

    sha256_expected = doc.baseline_sha256_hash
    hash_match = sha256_actual == sha256_expected

    # Cryptographic verification over the actual file digest using stored signature & public key
    signature_valid, latency_ms = verify_document_digest(
        doc.signature_algorithm,
        key_pair.public_key_b64,
        doc.signature_b64,
        sha256_actual,
    )

    if not hash_match:
        verdict = "Tampered"
        event_type = "TAMPER_DETECTED"
        alert_title = f"SHA-256 Tampering Detected: {doc.original_filename}"
        alert_msg = (
            f"Document '{doc.original_filename}' failed SHA-256 integrity verification "
            f"(Expected {sha256_expected[:12]}..., Got {sha256_actual[:12]}...). "
            f"Signature valid={signature_valid}."
        )
    elif not signature_valid:
        verdict = "Invalid Signature"
        event_type = "INVALID_SIGNATURE"
        alert_title = f"Invalid {doc.signature_algorithm} Signature: {doc.original_filename}"
        alert_msg = (
            f"Document '{doc.original_filename}' matched SHA-256 but failed "
            f"{doc.signature_algorithm} cryptographic signature verification."
        )
    else:
        verdict = "Verified"
        event_type = "VERIFICATION_PASSED"
        alert_title = None
        alert_msg = None

    ip = request.client.host if request.client else "127.0.0.1"
    assessment = run_threat_assessment(
        db=db,
        event_type=event_type,
        user=current_user,
        document_id=doc.id,
        ip_address=ip,
        user_agent=request.headers.get("user-agent"),
        hash_mismatch=not hash_match,
        signature_invalid=not signature_valid,
        algorithm_type=doc.signature_algorithm,
        file_size_kb=max(1.0, doc.file_size_bytes / 1024.0),
        latency_ms=latency_ms,
        alert_title=alert_title,
        alert_message=alert_msg,
        force_alert=(verdict != "Verified"),
        details={
            "verdict": verdict,
            "verification_source": verification_source,
            "sha256_expected": sha256_expected,
            "sha256_actual": sha256_actual,
        },
    )

    ml_res = assessment["ml"]
    qubo_res = assessment["qubo"]

    log = VerificationLog(
        document_id=doc.id,
        user_id=current_user.id,
        algorithm=doc.signature_algorithm,
        sha256_expected=sha256_expected,
        sha256_actual=sha256_actual,
        hash_match=hash_match,
        signature_valid=signature_valid,
        verdict=verdict,
        risk_level=qubo_res["risk_level"],
        threat_score=qubo_res["threat_score"],
        qubo_energy=qubo_res["qubo_energy"],
        ml_rf_probability=ml_res["rf_threat_probability"],
        ml_if_anomaly_score=ml_res["if_anomaly_score"],
        verification_source=verification_source,
        latency_ms=latency_ms,
        ip_address=ip,
        details_json={
            "active_qubo_indicators": qubo_res["active_indicators"],
            "recommended_actions": qubo_res["recommended_actions"],
        },
    )
    db.add(log)

    doc.sha256_hash = sha256_actual
    doc.status = verdict
    doc.risk_level = qubo_res["risk_level"]
    doc.threat_score = qubo_res["threat_score"]
    if verdict in ("Tampered", "Invalid Signature") and "LOCK_DOCUMENT" in qubo_res["recommended_actions"]:
        doc.is_locked = True

    db.commit()
    db.refresh(log)

    alert_obj = assessment["alert"]
    alert_dict = None
    if alert_obj:
        alert_dict = {
            "id": alert_obj.id,
            "title": alert_obj.title,
            "severity": alert_obj.severity,
            "risk_level": alert_obj.risk_level,
            "threat_score": alert_obj.threat_score,
            "status": alert_obj.status,
        }

    return VerificationResponse(
        log_id=log.id,
        document_id=doc.id,
        verdict=verdict,
        hash_match=hash_match,
        signature_valid=signature_valid,
        sha256_expected=sha256_expected,
        sha256_actual=sha256_actual,
        algorithm=doc.signature_algorithm,
        latency_ms=latency_ms,
        risk_level=qubo_res["risk_level"],
        threat_score=qubo_res["threat_score"],
        qubo_energy=qubo_res["qubo_energy"],
        ml_rf_probability=ml_res["rf_threat_probability"],
        ml_if_anomaly_score=ml_res["if_anomaly_score"],
        active_qubo_indicators=qubo_res["active_indicators"],
        recommended_actions=qubo_res["recommended_actions"],
        ml_details=ml_res,
        qubo_details=qubo_res,
        alert_generated=alert_dict,
    )


@router.post("/{doc_id}/simulate-tamper", response_model=VerificationResponse)
def simulate_document_tamper(
    doc_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Appends an unauthorized modification to the stored PDF bytes and runs verification
    to demonstrate real SHA-256 + signature + ML + QUBO tampering detection.
    """
    doc = _get_authorized_doc(doc_id, current_user, db)
    if not doc.signature_b64 or not doc.signature_algorithm or not doc.key_pair_id:
        raise HTTPException(
            status_code=400,
            detail="Sign the document first before running a tampering simulation.",
        )

    path = Path(doc.file_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Stored PDF file missing.")

    original_bytes = path.read_bytes()
    tamper_marker = f"\n% QUANTUMSHIELD_UNAUTHORIZED_MODIFICATION_{datetime.now(timezone.utc).isoformat()}\n".encode("utf-8")
    path.write_bytes(original_bytes + tamper_marker)

    sha256_actual = compute_sha256_file(path)
    sha256_expected = doc.baseline_sha256_hash
    hash_match = sha256_actual == sha256_expected

    key_pair = db.query(KeyPair).filter(KeyPair.id == doc.key_pair_id).first()
    signature_valid, latency_ms = verify_document_digest(
        doc.signature_algorithm,
        key_pair.public_key_b64,
        doc.signature_b64,
        sha256_actual,
    )

    ip = request.client.host if request.client else "127.0.0.1"
    assessment = run_threat_assessment(
        db=db,
        event_type="TAMPER_DETECTED",
        user=current_user,
        document_id=doc.id,
        ip_address=ip,
        user_agent=request.headers.get("user-agent"),
        hash_mismatch=not hash_match,
        signature_invalid=not signature_valid,
        algorithm_type=doc.signature_algorithm,
        file_size_kb=max(1.0, len(original_bytes) / 1024.0),
        latency_ms=latency_ms,
        alert_title=f"Document Tampering Detected: {doc.original_filename}",
        alert_message=(
            f"Unauthorized byte modification detected on '{doc.original_filename}'. "
            f"Baseline SHA-256 {sha256_expected[:12]}... != Actual {sha256_actual[:12]}..."
        ),
        force_alert=True,
        details={"verification_source": "tamper_sim", "sha256_expected": sha256_expected, "sha256_actual": sha256_actual},
    )
    ml_res = assessment["ml"]
    qubo_res = assessment["qubo"]

    log = VerificationLog(
        document_id=doc.id,
        user_id=current_user.id,
        algorithm=doc.signature_algorithm,
        sha256_expected=sha256_expected,
        sha256_actual=sha256_actual,
        hash_match=hash_match,
        signature_valid=signature_valid,
        verdict="Tampered",
        risk_level=qubo_res["risk_level"],
        threat_score=qubo_res["threat_score"],
        qubo_energy=qubo_res["qubo_energy"],
        ml_rf_probability=ml_res["rf_threat_probability"],
        ml_if_anomaly_score=ml_res["if_anomaly_score"],
        verification_source="tamper_sim",
        latency_ms=latency_ms,
        ip_address=ip,
        details_json={
            "active_qubo_indicators": qubo_res["active_indicators"],
            "recommended_actions": qubo_res["recommended_actions"],
        },
    )
    db.add(log)

    doc.sha256_hash = sha256_actual
    doc.file_size_bytes = len(original_bytes) + len(tamper_marker)
    doc.status = "Tampered"
    doc.risk_level = qubo_res["risk_level"]
    doc.threat_score = qubo_res["threat_score"]
    doc.is_locked = True
    db.commit()
    db.refresh(log)

    alert_obj = assessment["alert"]
    return VerificationResponse(
        log_id=log.id,
        document_id=doc.id,
        verdict="Tampered",
        hash_match=hash_match,
        signature_valid=signature_valid,
        sha256_expected=sha256_expected,
        sha256_actual=sha256_actual,
        algorithm=doc.signature_algorithm,
        latency_ms=latency_ms,
        risk_level=qubo_res["risk_level"],
        threat_score=qubo_res["threat_score"],
        qubo_energy=qubo_res["qubo_energy"],
        ml_rf_probability=ml_res["rf_threat_probability"],
        ml_if_anomaly_score=ml_res["if_anomaly_score"],
        active_qubo_indicators=qubo_res["active_indicators"],
        recommended_actions=qubo_res["recommended_actions"],
        ml_details=ml_res,
        qubo_details=qubo_res,
        alert_generated={
            "id": alert_obj.id,
            "title": alert_obj.title,
            "severity": alert_obj.severity,
            "risk_level": alert_obj.risk_level,
            "threat_score": alert_obj.threat_score,
            "status": alert_obj.status,
        }
        if alert_obj
        else None,
    )


@router.post("/{doc_id}/unlock", response_model=DocumentOut)
def unlock_document(
    doc_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Only administrators can unlock quarantined documents.")
    doc = db.query(Document).filter(Document.id == doc_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")
    doc.is_locked = False
    db.commit()
    db.refresh(doc)
    return _to_doc_out(doc, db)


@router.delete("/{doc_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_document(
    doc_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = _get_authorized_doc(doc_id, current_user, db)
    path = Path(doc.file_path)
    if path.exists():
        path.unlink(missing_ok=True)
    db.delete(doc)
    db.commit()
    return None
