from datetime import datetime, timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Document, KeyPair, SecurityAlert, User
from ..schemas import (
    AuthTokenResponse,
    UserLoginRequest,
    UserOut,
    UserRegisterRequest,
    UserStatusUpdate,
)
from ..security import (
    create_access_token,
    get_current_user,
    hash_password,
    require_admin,
    verify_password,
)
from ..threat_pipeline import run_threat_assessment

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


@router.post("/register", response_model=AuthTokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: UserRegisterRequest, request: Request, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == payload.email.lower()).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    # Allow standard user registration; only allow admin self-registration if zero admins exist
    has_admin = db.query(User).filter(User.role == "admin").first() is not None
    assigned_role = "user"
    if payload.role == "admin" and not has_admin:
        assigned_role = "admin"

    ip = _client_ip(request)
    user = User(
        full_name=payload.full_name.strip(),
        email=payload.email.lower(),
        password_hash=hash_password(payload.password),
        role=assigned_role,
        is_active=True,
        last_known_ip=ip,
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.flush()

    run_threat_assessment(
        db=db,
        event_type="REGISTER",
        user=user,
        ip_address=ip,
        user_agent=request.headers.get("user-agent"),
        algorithm_type="ML-DSA-65",
        details={"registered_role": assigned_role},
    )
    db.commit()
    db.refresh(user)

    token = create_access_token(user.id, user.email, user.role)
    return AuthTokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/login", response_model=AuthTokenResponse)
def login(payload: UserLoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    ua = request.headers.get("user-agent")
    user = db.query(User).filter(User.email == payload.email.lower()).first()

    if not user or not verify_password(payload.password, user.password_hash):
        if user:
            assessment = run_threat_assessment(
                db=db,
                event_type="LOGIN_FAILED",
                user=user,
                ip_address=ip,
                user_agent=ua,
                algorithm_type="Ed25519",
                alert_title="Failed Login Attempt Detected",
                details={"email": payload.email.lower(), "reason": "invalid_password"},
            )
            db.commit()
            risk = assessment["qubo"]["risk_level"]
            if risk == "High Risk":
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid credentials. Multiple failed attempts triggered a High Risk security alert.",
                )
        else:
            run_threat_assessment(
                db=db,
                event_type="LOGIN_FAILED",
                user=None,
                ip_address=ip,
                user_agent=ua,
                algorithm_type="Ed25519",
                telemetry_override={"failed_attempts_1h": 2, "is_new_ip": True},
                details={"email": payload.email.lower(), "reason": "unknown_email"},
            )
            db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account has been suspended by an administrator.",
        )

    run_threat_assessment(
        db=db,
        event_type="LOGIN_SUCCESS",
        user=user,
        ip_address=ip,
        user_agent=ua,
        algorithm_type="ML-DSA-65",
        details={"role": user.role},
    )

    user.last_known_ip = ip
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    token = create_access_token(user.id, user.email, user.role)
    return AuthTokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    return UserOut.model_validate(current_user)


@router.get("/users")
def list_users(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    users = db.query(User).order_by(User.created_at.desc()).all()
    results = []
    for u in users:
        doc_count = db.query(Document).filter(Document.owner_id == u.id).count()
        key_count = db.query(KeyPair).filter(KeyPair.user_id == u.id, KeyPair.is_active == True).count()
        alert_count = db.query(SecurityAlert).filter(SecurityAlert.user_id == u.id, SecurityAlert.status == "Open").count()
        results.append({
            **UserOut.model_validate(u).model_dump(),
            "document_count": doc_count,
            "active_key_count": key_count,
            "open_alert_count": alert_count,
        })
    return results


@router.patch("/users/{user_id}/status", response_model=UserOut)
def update_user_status(
    user_id: int,
    payload: UserStatusUpdate,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if user_id == admin.id and not payload.is_active:
        raise HTTPException(status_code=400, detail="Administrators cannot suspend their own account.")
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    user.is_active = payload.is_active
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)
