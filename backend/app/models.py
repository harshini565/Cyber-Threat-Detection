from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="user", index=True)  # "user" | "admin"
    is_active = Column(Boolean, nullable=False, default=True)
    last_known_ip = Column(String(64), nullable=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    key_pairs = relationship("KeyPair", back_populates="user", cascade="all, delete-orphan")
    documents = relationship(
        "Document",
        back_populates="owner",
        foreign_keys="Document.owner_id",
        cascade="all, delete-orphan",
    )


class KeyPair(Base):
    __tablename__ = "key_pairs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    algorithm = Column(String(32), nullable=False, index=True)  # "Ed25519" | "ML-DSA-65"
    label = Column(String(120), nullable=False)
    public_key_b64 = Column(Text, nullable=False)
    key_fingerprint = Column(String(64), nullable=False, index=True)
    # AES-256-GCM encrypted envelope; never exposed in API responses
    encrypted_private_key = Column(Text, nullable=False)
    public_key_size_bytes = Column(Integer, nullable=False)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    revoked_at = Column(DateTime(timezone=True), nullable=True)

    user = relationship("User", back_populates="key_pairs")


class Document(Base):
    __tablename__ = "documents"

    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    original_filename = Column(String(255), nullable=False)
    file_path = Column(String(500), nullable=False)
    file_size_bytes = Column(Integer, nullable=False)
    page_count = Column(Integer, nullable=False, default=1)
    sha256_hash = Column(String(64), nullable=False, index=True)
    baseline_sha256_hash = Column(String(64), nullable=False)
    signature_algorithm = Column(String(32), nullable=True)  # "Ed25519" | "ML-DSA-65"
    signature_b64 = Column(Text, nullable=True)
    key_pair_id = Column(Integer, ForeignKey("key_pairs.id", ondelete="SET NULL"), nullable=True)
    signed_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    signed_at = Column(DateTime(timezone=True), nullable=True)
    status = Column(String(32), nullable=False, default="Unsigned", index=True)
    risk_level = Column(String(20), nullable=False, default="Safe", index=True)
    threat_score = Column(Float, nullable=False, default=5.0)
    is_locked = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    owner = relationship("User", back_populates="documents", foreign_keys=[owner_id])
    key_pair = relationship("KeyPair", foreign_keys=[key_pair_id])
    verification_logs = relationship(
        "VerificationLog", back_populates="document", cascade="all, delete-orphan"
    )


class VerificationLog(Base):
    __tablename__ = "verification_logs"

    id = Column(Integer, primary_key=True, index=True)
    document_id = Column(Integer, ForeignKey("documents.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    algorithm = Column(String(32), nullable=True)
    sha256_expected = Column(String(64), nullable=False)
    sha256_actual = Column(String(64), nullable=False)
    hash_match = Column(Boolean, nullable=False)
    signature_valid = Column(Boolean, nullable=False)
    verdict = Column(String(32), nullable=False, index=True)  # Verified | Tampered | Invalid Signature | Unsigned
    risk_level = Column(String(20), nullable=False, index=True)  # Safe | Suspicious | High Risk
    threat_score = Column(Float, nullable=False)
    qubo_energy = Column(Float, nullable=False)
    ml_rf_probability = Column(Float, nullable=False)
    ml_if_anomaly_score = Column(Float, nullable=False)
    verification_source = Column(String(32), nullable=False, default="stored")
    latency_ms = Column(Float, nullable=False, default=0.0)
    ip_address = Column(String(64), nullable=True)
    details_json = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    document = relationship("Document", back_populates="verification_logs")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    document_id = Column(Integer, ForeignKey("documents.id", ondelete="SET NULL"), nullable=True, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(255), nullable=True)
    request_rate_per_min = Column(Float, nullable=False, default=1.0)
    failed_attempts_1h = Column(Integer, nullable=False, default=0)
    hour_of_day = Column(Integer, nullable=False, default=12)
    is_new_ip = Column(Boolean, nullable=False, default=False)
    hash_mismatch = Column(Boolean, nullable=False, default=False)
    signature_invalid = Column(Boolean, nullable=False, default=False)
    algorithm_type = Column(String(32), nullable=True)
    ml_rf_prob = Column(Float, nullable=False, default=0.0)
    ml_if_score = Column(Float, nullable=False, default=0.0)
    qubo_score = Column(Float, nullable=False, default=0.0)
    qubo_energy = Column(Float, nullable=False, default=0.0)
    risk_level = Column(String(20), nullable=False, default="Safe", index=True)
    active_qubo_indicators = Column(JSON, nullable=True)
    recommended_actions = Column(JSON, nullable=True)
    details_json = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True)
    document_id = Column(Integer, ForeignKey("documents.id", ondelete="SET NULL"), nullable=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    title = Column(String(180), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, default="Medium", index=True)  # Low | Medium | High | Critical
    risk_level = Column(String(20), nullable=False, default="Suspicious", index=True)
    threat_score = Column(Float, nullable=False, default=50.0)
    status = Column(String(20), nullable=False, default="Open", index=True)  # Open | Acknowledged | Resolved
    acknowledged_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    resolved_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)
