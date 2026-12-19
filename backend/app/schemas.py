from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, EmailStr, Field


# --- Auth ---
class UserRegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(..., min_length=6, max_length=128)
    role: str = Field(default="user", pattern="^(user|admin)$")


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1)


class UserOut(BaseModel):
    id: int
    full_name: str
    email: str
    role: str
    is_active: bool
    last_known_ip: Optional[str] = None
    last_login_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class UserStatusUpdate(BaseModel):
    is_active: bool


# --- Keys ---
class KeyGenerateRequest(BaseModel):
    algorithm: str = Field(..., pattern="^(Ed25519|ML-DSA-65)$")
    label: str = Field(..., min_length=2, max_length=120)


class KeyPairOut(BaseModel):
    id: int
    user_id: int
    algorithm: str
    label: str
    public_key_b64: str
    key_fingerprint: str
    public_key_size_bytes: int
    is_active: bool
    created_at: datetime
    revoked_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


# --- Documents ---
class DocumentSignRequest(BaseModel):
    key_pair_id: Optional[int] = None
    algorithm: str = Field(default="ML-DSA-65", pattern="^(Ed25519|ML-DSA-65)$")


class DocumentOut(BaseModel):
    id: int
    owner_id: int
    owner_name: Optional[str] = None
    filename: str
    original_filename: str
    file_size_bytes: int
    page_count: int
    sha256_hash: str
    baseline_sha256_hash: str
    signature_algorithm: Optional[str] = None
    signature_preview: Optional[str] = None
    key_pair_id: Optional[int] = None
    signed_by_id: Optional[int] = None
    signed_at: Optional[datetime] = None
    status: str
    risk_level: str
    threat_score: float
    is_locked: bool
    created_at: datetime
    updated_at: datetime


class VerificationResponse(BaseModel):
    log_id: int
    document_id: int
    verdict: str
    hash_match: bool
    signature_valid: bool
    sha256_expected: str
    sha256_actual: str
    algorithm: Optional[str] = None
    latency_ms: float
    risk_level: str
    threat_score: float
    qubo_energy: float
    ml_rf_probability: float
    ml_if_anomaly_score: float
    active_qubo_indicators: List[str]
    recommended_actions: List[str]
    ml_details: Dict[str, Any]
    qubo_details: Dict[str, Any]
    alert_generated: Optional[Dict[str, Any]] = None


# --- Security Activity & Threat Lab ---
class ActivityAnalyzeRequest(BaseModel):
    event_type: str = Field(default="ACTIVITY_ANALYZED", max_length=64)
    failed_attempts_1h: int = Field(default=0, ge=0, le=100)
    request_rate_per_min: float = Field(default=2.0, ge=0.1, le=200.0)
    hour_of_day: int = Field(default=14, ge=0, le=23)
    is_new_ip: bool = False
    hash_mismatch: bool = False
    signature_invalid: bool = False
    algorithm_type: str = Field(default="ML-DSA-65", pattern="^(Ed25519|ML-DSA-65|None)$")
    file_size_kb: float = Field(default=150.0, ge=1.0, le=50000.0)
    latency_ms: float = Field(default=15.0, ge=0.1, le=5000.0)
    persist_event: bool = True
    document_id: Optional[int] = None


class SecurityAlertOut(BaseModel):
    id: int
    event_id: Optional[int] = None
    document_id: Optional[int] = None
    user_id: Optional[int] = None
    user_email: Optional[str] = None
    document_name: Optional[str] = None
    title: str
    message: str
    severity: str
    risk_level: str
    threat_score: float
    status: str
    created_at: datetime
    updated_at: datetime
