import base64
from datetime import datetime, timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from ..crypto_engine import generate_keypair
from ..database import get_db
from ..models import KeyPair, User
from ..schemas import KeyGenerateRequest, KeyPairOut
from ..security import encrypt_private_key, get_current_user
from ..threat_pipeline import run_threat_assessment

router = APIRouter(prefix="/api/keys", tags=["Cryptographic Keys"])


@router.get("", response_model=List[KeyPairOut])
def list_keys(
    include_all: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(KeyPair)
    if not (include_all and current_user.role == "admin"):
        q = q.filter(KeyPair.user_id == current_user.id)
    keys = q.order_by(KeyPair.created_at.desc()).all()
    return [KeyPairOut.model_validate(k) for k in keys]


@router.post("/generate", response_model=KeyPairOut, status_code=status.HTTP_201_CREATED)
def generate_user_keypair(
    payload: KeyGenerateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    pk_bytes, sk_bytes, fingerprint = generate_keypair(payload.algorithm)
    encrypted_sk = encrypt_private_key(sk_bytes, current_user.id)
    pk_b64 = base64.b64encode(pk_bytes).decode("ascii")

    key_pair = KeyPair(
        user_id=current_user.id,
        algorithm=payload.algorithm,
        label=payload.label.strip(),
        public_key_b64=pk_b64,
        key_fingerprint=fingerprint,
        encrypted_private_key=encrypted_sk,
        public_key_size_bytes=len(pk_bytes),
        is_active=True,
    )
    db.add(key_pair)
    db.flush()

    ip = request.client.host if request.client else "127.0.0.1"
    run_threat_assessment(
        db=db,
        event_type="KEY_GENERATED",
        user=current_user,
        ip_address=ip,
        user_agent=request.headers.get("user-agent"),
        algorithm_type=payload.algorithm,
        details={
            "key_pair_id": key_pair.id,
            "algorithm": payload.algorithm,
            "fingerprint": fingerprint,
            "public_key_bytes": len(pk_bytes),
        },
    )
    db.commit()
    db.refresh(key_pair)
    return KeyPairOut.model_validate(key_pair)


@router.post("/{key_id}/revoke", response_model=KeyPairOut)
def revoke_keypair(
    key_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    key_pair = db.query(KeyPair).filter(KeyPair.id == key_id).first()
    if not key_pair:
        raise HTTPException(status_code=404, detail="Key pair not found.")
    if key_pair.user_id != current_user.id and current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Not authorized to revoke this key pair.")
    if not key_pair.is_active:
        raise HTTPException(status_code=400, detail="Key pair is already revoked.")

    key_pair.is_active = False
    key_pair.revoked_at = datetime.now(timezone.utc)

    ip = request.client.host if request.client else "127.0.0.1"
    run_threat_assessment(
        db=db,
        event_type="KEY_REVOKED",
        user=current_user,
        ip_address=ip,
        user_agent=request.headers.get("user-agent"),
        algorithm_type=key_pair.algorithm,
        details={"key_pair_id": key_pair.id, "fingerprint": key_pair.key_fingerprint},
    )
    db.commit()
    db.refresh(key_pair)
    return KeyPairOut.model_validate(key_pair)
