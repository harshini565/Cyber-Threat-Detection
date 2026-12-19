from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from .config import settings
from .database import Base, SessionLocal, engine
from .ml_engine import ml_engine
from .routers import auth, dashboard, documents, keys, reports, security
from .seed import seed_initial_data


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Ensure tables exist in PostgreSQL, ML models are ready, and sample data is seeded
    Base.metadata.create_all(bind=engine)
    ml_engine.load_or_train()
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="QuantumShield API",
    description="Quantum-Inspired Cyber Threat Detection for Digital Signature Security",
    version=settings.APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(keys.router)
app.include_router(documents.router)
app.include_router(security.router)
app.include_router(dashboard.router)
app.include_router(reports.router)


@app.get("/api/health")
def health_check():
    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        db_status = "connected"
    except Exception as exc:
        db_status = f"error: {exc}"
    finally:
        db.close()

    return {
        "status": "ok" if db_status == "connected" else "degraded",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "database": db_status,
        "ml_models_loaded": ml_engine.rf_model is not None and ml_engine.if_model is not None,
    }
