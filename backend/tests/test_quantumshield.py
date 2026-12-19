import io
import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient
from reportlab.pdfgen import canvas

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.crypto_engine import (
    compute_sha256_bytes,
    generate_keypair,
    sign_document_digest,
    verify_document_digest,
)
from app.main import app
from app.ml_engine import ml_engine
from app.qubo_engine import evaluate_quantum_threat_score
from app.security import decrypt_private_key, encrypt_private_key


def _make_pdf_bytes(text: str = "QuantumShield Test Document") -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.drawString(72, 720, text)
    c.showPage()
    c.save()
    return buf.getvalue()


def test_crypto_ed25519_and_mldsa65():
    doc_bytes = _make_pdf_bytes("Crypto Unit Test")
    digest = compute_sha256_bytes(doc_bytes)
    tampered_digest = compute_sha256_bytes(doc_bytes + b"tamper")

    for alg in ("Ed25519", "ML-DSA-65"):
        pk, sk, fp = generate_keypair(alg)
        assert len(fp) == 64

        wrapped = encrypt_private_key(sk, user_id=99)
        assert sk.hex() not in wrapped
        unwrapped = decrypt_private_key(wrapped, user_id=99)
        assert unwrapped == sk

        import base64
        pk_b64 = base64.b64encode(pk).decode("ascii")
        sig_b64, sign_ms = sign_document_digest(alg, unwrapped, digest)
        assert sign_ms >= 0.0

        valid, ver_ms = verify_document_digest(alg, pk_b64, sig_b64, digest)
        assert valid is True
        assert ver_ms >= 0.0

        invalid, _ = verify_document_digest(alg, pk_b64, sig_b64, tampered_digest)
        assert invalid is False


def test_ml_and_qubo_engines():
    metrics = ml_engine.load_or_train()
    assert metrics["random_forest"]["accuracy"] >= 0.90

    safe_signals = {
        "failed_attempts_1h": 0,
        "request_rate_per_min": 2.0,
        "hour_of_day": 14,
        "is_off_hours": 0,
        "is_new_ip": 0,
        "hash_mismatch": 0,
        "signature_invalid": 0,
        "is_post_quantum": 1,
        "file_size_kb": 120.0,
        "latency_ms": 15.0,
    }
    ml_safe = ml_engine.predict(safe_signals)
    qubo_safe = evaluate_quantum_threat_score({
        **safe_signals,
        "rf_threat_probability": ml_safe["rf_threat_probability"],
        "if_anomaly_score": ml_safe["if_anomaly_score"],
        "algorithm_type": "ML-DSA-65",
    })
    assert qubo_safe["risk_level"] == "Safe"
    assert qubo_safe["threat_score"] < 35.0

    attack_signals = {
        "failed_attempts_1h": 7,
        "request_rate_per_min": 32.0,
        "hour_of_day": 2,
        "is_off_hours": 1,
        "is_new_ip": 1,
        "hash_mismatch": 1,
        "signature_invalid": 1,
        "is_post_quantum": 0,
        "file_size_kb": 1400.0,
        "latency_ms": 12.0,
    }
    ml_atk = ml_engine.predict(attack_signals)
    qubo_atk = evaluate_quantum_threat_score({
        **attack_signals,
        "rf_threat_probability": ml_atk["rf_threat_probability"],
        "if_anomaly_score": ml_atk["if_anomaly_score"],
        "algorithm_type": "Ed25519",
    })
    assert qubo_atk["risk_level"] == "High Risk"
    assert qubo_atk["threat_score"] >= 70.0
    assert "HASH_TAMPER" in qubo_atk["active_indicators"]
    assert "SIG_INVALID" in qubo_atk["active_indicators"]
    assert qubo_atk["qubo_energy"] < 0.0
    assert len(qubo_atk["annealing_trace"]) > 1


def test_full_api_workflow():
    with TestClient(app) as client:
        # 1. Health & PostgreSQL connectivity
        r = client.get("/api/health")
        assert r.status_code == 200
        health = r.json()
        assert health["database"] == "connected"
        assert health["ml_models_loaded"] is True

        # 2. Register unique user
        import uuid
        email = f"pytest_{uuid.uuid4().hex[:8]}@quantumshield.io"
        r = client.post("/api/auth/register", json={
            "full_name": "Pytest Security Engineer",
            "email": email,
            "password": "StrongPassword@2026",
            "role": "user",
        })
        assert r.status_code == 201
        token = r.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Role guard check: user cannot hit admin dashboard
        r = client.get("/api/dashboard/admin", headers=headers)
        assert r.status_code == 403

        # 3. Generate ML-DSA-65 keypair & verify private key is never exposed
        r = client.post("/api/keys/generate", json={"algorithm": "ML-DSA-65", "label": "Pytest PQC Key"}, headers=headers)
        assert r.status_code == 201
        key_data = r.json()
        assert "encrypted_private_key" not in key_data
        assert "private_key" not in key_data

        # 4. Reject invalid non-PDF upload
        r = client.post(
            "/api/documents/upload",
            files={"file": ("evil.txt", b"not a pdf", "text/plain")},
            headers=headers,
        )
        assert r.status_code == 400

        # 5. Upload real PDF
        pdf_bytes = _make_pdf_bytes("SIH 2026 Pytest Verified Contract")
        r = client.post(
            "/api/documents/upload",
            files={"file": ("contract_test.pdf", pdf_bytes, "application/pdf")},
            headers=headers,
        )
        assert r.status_code == 201
        doc = r.json()
        doc_id = doc["id"]

        # 6. Sign with ML-DSA-65
        r = client.post(
            f"/api/documents/{doc_id}/sign",
            json={"algorithm": "ML-DSA-65", "key_pair_id": key_data["id"]},
            headers=headers,
        )
        assert r.status_code == 200
        assert r.json()["status"] == "Signed"

        # 7. Verify stored PDF -> Verified & Safe
        r = client.post(f"/api/documents/{doc_id}/verify", headers=headers)
        assert r.status_code == 200
        ver_ok = r.json()
        assert ver_ok["verdict"] == "Verified"
        assert ver_ok["hash_match"] is True
        assert ver_ok["signature_valid"] is True
        assert ver_ok["risk_level"] == "Safe"

        # 8. Upload a tampered PDF copy -> Tampered & High Risk + Alert generated
        tampered_pdf = pdf_bytes + b"\n% TAMPERED_COPY\n"
        r = client.post(
            f"/api/documents/{doc_id}/verify",
            files={"file": ("tampered_copy.pdf", tampered_pdf, "application/pdf")},
            headers=headers,
        )
        assert r.status_code == 200
        ver_bad = r.json()
        assert ver_bad["verdict"] == "Tampered"
        assert ver_bad["hash_match"] is False
        assert ver_bad["signature_valid"] is False
        assert ver_bad["risk_level"] == "High Risk"
        assert ver_bad["alert_generated"] is not None

        # 9. Threat Lab Interactive Analysis
        r = client.post(
            "/api/security/analyze-activity",
            json={
                "event_type": "PYTEST_BRUTE_FORCE",
                "failed_attempts_1h": 9,
                "request_rate_per_min": 40,
                "hour_of_day": 1,
                "is_new_ip": True,
                "hash_mismatch": False,
                "signature_invalid": False,
                "algorithm_type": "Ed25519",
                "persist_event": False,
            },
            headers=headers,
        )
        assert r.status_code == 200
        assert r.json()["qubo"]["risk_level"] == "High Risk"

        # 10. Admin login & analytics + CSV/PDF export
        r = client.post("/api/auth/login", json={
            "email": "admin@quantumshield.io",
            "password": "Admin@123",
        })
        assert r.status_code == 200
        admin_headers = {"Authorization": f"Bearer {r.json()['access_token']}"}

        r = client.get("/api/dashboard/admin", headers=admin_headers)
        assert r.status_code == 200
        assert r.json()["kpis"]["total_documents"] >= 5

        r = client.get("/api/reports/export/csv?scope=all", headers=admin_headers)
        assert r.status_code == 200
        assert "Algorithm" in r.text

        r = client.get("/api/reports/export/pdf?scope=all", headers=admin_headers)
        assert r.status_code == 200
        assert r.content.startswith(b"%PDF")
