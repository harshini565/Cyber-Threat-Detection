# QuantumShield — Quantum-Inspired Cyber Threat Detection for Digital Signature Security

**QuantumShield** is an end-to-end cybersecurity web platform combining **Post-Quantum Cryptography (NIST FIPS 204 ML-DSA-65)**, **Classical Ed25519**, **SHA-256 Document Tampering Detection**, **Machine Learning Anomaly Detection (Random Forest + Isolation Forest)**, and **Quantum-Inspired Optimization (QUBO + Simulated Annealing)** backed by **FastAPI**, **PostgreSQL**, **React.js**, **Tailwind CSS**, and **Chart.js**.

---

## Core Architecture & Modules

1. **Role-Based Authentication & Security** (`backend/app/routers/auth.py`, `backend/app/security.py`)
   - User registration & login with bcrypt password hashing and HS256 JWT tokens.
   - Distinct `user` and `admin` role guards across APIs and UI routes.
   - Private keys are **never stored in plain text** and **never returned to the frontend** — they are encrypted at rest with HKDF-SHA256 + AES-256-GCM (`authenticated associated data = user_id`) and decrypted only transiently in backend memory during signing.

2. **PDF Document Management, Signing & Tamper Detection** (`backend/app/routers/documents.py`, `backend/app/crypto_engine.py`)
   - Upload and validate PDF documents (`pypdf`), compute baseline **SHA-256** digest, and store document metadata in PostgreSQL.
   - Sign documents with **ML-DSA-65** (`dilithium-py`, NIST FIPS 204) or **Ed25519** (`cryptography`).
   - Verify stored documents or upload an external PDF copy to detect byte-level tampering (`HASH_MISMATCH`) or forged signatures (`INVALID_SIGNATURE`).
   - Built-in **Tamper Test** simulator for live cybersecurity demonstrations.

3. **Machine Learning Threat Detection** (`backend/app/ml_engine.py`)
   - **Random Forest Classifier** (180 trees, 3-class `Safe` / `Suspicious` / `High Risk`) trained on 3,000 behavioral + cryptographic telemetry samples.
   - **Isolation Forest** (160 trees, fitted exclusively on normal baseline traffic) for unsupervised zero-day anomaly scoring.
   - Persists trained models (`joblib`) and exposes accuracy, weighted F1 score, anomaly recall, and feature importances to the Admin Analytics dashboard.

4. **Quantum-Inspired QUBO + Simulated Annealing Engine** (`backend/app/qubo_engine.py`)
   - Formulates an $8 \times 8$ Quadratic Unconstrained Binary Optimization (QUBO) Hamiltonian $E(x) = x^T Q x$ over binary threat indicators (`HASH_TAMPER`, `SIG_INVALID`, `ML_RF_THREAT`, `ML_IF_ANOMALY`, `VELOCITY_BURST`, `CONTEXT_DRIFT`, `CLASSICAL_EXPOSURE`, `CRITICAL_ASSET`).
   - Minimizes $E(x)$ using multi-start **Simulated Annealing** with geometric cooling and visualizes the energy convergence curve and QUBO matrix in the UI.
   - Solves a secondary 5-variable **QUBO Mitigation Optimizer** to recommend optimal automated defense actions (`LOCK_DOCUMENT`, `REVOKE_SIGNING_KEY`, `REQUIRE_STEPUP_AUTH`, `UPGRADE_TO_ML_DSA`, `ESCALATE_SOC_ADMIN`).

5. **Real-Time Alerts, Activity Monitoring & Admin SOC Analytics** (`backend/app/routers/security.py`, `dashboard.py`, `reports.py`)
   - Automatically triggers `SecurityAlert` rows in PostgreSQL whenever risk is `Suspicious` or `High Risk`.
   - Live topbar threat posture & alert badge polling (`/api/dashboard/live-pulse`).
   - Interactive **ML & QUBO Threat Lab** for testing custom attack scenarios.
   - Admin SOC dashboard with Chart.js visualizations, user access control, model retraining, and downloadable **CSV** & **PDF** audit reports (`reportlab`).

---

## Project Structure

```text
quantumshield/
├── backend/
│   ├── app/
│   │   ├── main.py             # FastAPI app + DB table init + ML init + sample seeding
│   │   ├── config.py           # Environment configuration
│   │   ├── database.py         # SQLAlchemy PostgreSQL session engine
│   │   ├── models.py           # Users, KeyPairs, Documents, VerificationLogs, SecurityEvents, SecurityAlerts
│   │   ├── schemas.py          # Pydantic schemas
│   │   ├── security.py         # JWT, bcrypt, AES-256-GCM private key wrapping
│   │   ├── crypto_engine.py    # SHA-256, Ed25519, NIST FIPS 204 ML-DSA-65
│   │   ├── ml_engine.py        # Random Forest + Isolation Forest training & inference
│   │   ├── qubo_engine.py      # QUBO matrix builder & Simulated Annealing solver
│   │   ├── threat_pipeline.py  # Telemetry + ML + QUBO + Auto-Alert pipeline
│   │   ├── seed.py             # Sample users, keys, PDFs, tampered sample & alerts
│   │   └── routers/            # auth, keys, documents, security, dashboard, reports
│   ├── tests/
│   │   └── test_quantumshield.py
│   ├── requirements.txt
│   └── .env.example
├── frontend/
│   ├── package.json
│   ├── tailwind.config.js
│   ├── vite.config.js
│   └── src/
│       ├── api/client.js
│       ├── context/AuthContext.jsx
│       ├── components/         # Layout, StatCard, StatusBadge, QuboModal
│       └── pages/              # Login, Register, UserDashboard, Documents, Keys, Alerts, ThreatLab, AdminDashboard
├── start_postgres.ps1
├── start_backend.ps1
└── start_frontend.ps1
```

---

## Prerequisites

- **Python 3.11+** (tested on Python 3.13.5)
- **Node.js 20+** and **npm** (tested on Node v24.17.0)
- **PostgreSQL 14+** (either a system PostgreSQL installation or the local portable PostgreSQL 17 cluster in `.postgres/`)

---

## Installation & Execution

### 1. Database Setup (PostgreSQL)

If using the bundled local PostgreSQL 17 setup:
```powershell
.\start_postgres.ps1
```

Or if using your own PostgreSQL instance, create the database and user matching `backend/.env.example`:
```sql
CREATE USER quantumshield WITH PASSWORD 'quantumshield_pass';
CREATE DATABASE quantumshield_db OWNER quantumshield;
```

### 2. Backend Setup (FastAPI + ML + PQC)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
On first startup, the backend automatically:
- Creates all PostgreSQL tables
- Trains and persists the Random Forest & Isolation Forest models in `backend/ml_artifacts/`
- Seeds sample users, encrypted Ed25519 & ML-DSA-65 keys, sample PDFs, a tampered document demo, and security alerts

### 3. Frontend Setup (React + Tailwind + Chart.js)

```powershell
cd frontend
npm install
npm run dev
```

Open **http://localhost:3000** in your browser. (API proxy forwards `/api/*` to `http://127.0.0.1:8000`.)

---

## Demo Credentials

| Role | Email | Password |
| :--- | :--- | :--- |
| **SOC Admin** | `admin@quantumshield.io` | `Admin@123` |
| **Security Analyst (User)** | `analyst@quantumshield.io` | `User@123` |
| **Compliance Officer (User)** | `ops@quantumshield.io` | `User@123` |

---

## Running Automated Tests

Ensure PostgreSQL is running, then run:
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
```
