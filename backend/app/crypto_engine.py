import base64
import hashlib
import io
import time
from pathlib import Path
from typing import Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from dilithium_py.ml_dsa import ML_DSA_65
from pypdf import PdfReader

SUPPORTED_ALGORITHMS = ("Ed25519", "ML-DSA-65")


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def validate_and_inspect_pdf(data: bytes) -> int:
    """Validates that the payload is a readable PDF and returns its page count."""
    if not data or len(data) < 8 or not data.lstrip().startswith(b"%PDF-"):
        raise ValueError("Uploaded file is not a valid PDF document (missing %PDF header).")
    try:
        reader = PdfReader(io.BytesIO(data))
        pages = len(reader.pages)
        if pages < 1:
            raise ValueError("PDF contains zero pages.")
        return pages
    except Exception as exc:
        raise ValueError(f"Invalid or corrupted PDF structure: {exc}") from exc


def canonical_signing_message(sha256_hex: str) -> bytes:
    """Domain-separated canonical message derived from the document's SHA-256 digest."""
    return b"QUANTUMSHIELD-PDF-SIG-V1:" + bytes.fromhex(sha256_hex)


def generate_keypair(algorithm: str) -> Tuple[bytes, bytes, str]:
    """Generates (public_key_bytes, private_key_bytes, sha256_fingerprint)."""
    if algorithm == "Ed25519":
        sk_obj = Ed25519PrivateKey.generate()
        pk_obj = sk_obj.public_key()
        sk_bytes = sk_obj.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pk_bytes = pk_obj.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    elif algorithm == "ML-DSA-65":
        pk_bytes, sk_bytes = ML_DSA_65.keygen()
    else:
        raise ValueError(f"Unsupported signature algorithm: {algorithm}")

    fingerprint = hashlib.sha256(pk_bytes).hexdigest()
    return pk_bytes, sk_bytes, fingerprint


def sign_document_digest(algorithm: str, private_key_bytes: bytes, sha256_hex: str) -> Tuple[str, float]:
    """Signs the document SHA-256 digest using Ed25519 or ML-DSA-65.
    Returns (base64_signature, signing_latency_ms).
    """
    msg = canonical_signing_message(sha256_hex)
    t0 = time.perf_counter()

    if algorithm == "Ed25519":
        sk_obj = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
        sig_bytes = sk_obj.sign(msg)
    elif algorithm == "ML-DSA-65":
        sig_bytes = ML_DSA_65.sign(private_key_bytes, msg)
    else:
        raise ValueError(f"Unsupported signature algorithm: {algorithm}")

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return base64.b64encode(sig_bytes).decode("ascii"), latency_ms


def verify_document_digest(
    algorithm: str, public_key_b64: str, signature_b64: str, sha256_hex: str
) -> Tuple[bool, float]:
    """Verifies a classical Ed25519 or post-quantum ML-DSA-65 signature against a SHA-256 digest.
    Returns (is_valid, verify_latency_ms).
    """
    msg = canonical_signing_message(sha256_hex)
    t0 = time.perf_counter()
    try:
        pk_bytes = base64.b64decode(public_key_b64)
        sig_bytes = base64.b64decode(signature_b64)

        if algorithm == "Ed25519":
            pk_obj = Ed25519PublicKey.from_public_bytes(pk_bytes)
            pk_obj.verify(sig_bytes, msg)
            valid = True
        elif algorithm == "ML-DSA-65":
            valid = bool(ML_DSA_65.verify(pk_bytes, msg, sig_bytes))
        else:
            valid = False
    except (InvalidSignature, ValueError, Exception):
        valid = False

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return valid, latency_ms
