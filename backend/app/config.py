from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    APP_NAME: str = "QuantumShield"
    APP_VERSION: str = "1.0.0"
    DATABASE_URL: str = (
        "postgresql+psycopg2://quantumshield:quantumshield_pass@localhost:5432/quantumshield_db"
    )
    JWT_SECRET_KEY: str = "quantumshield-dev-jwt-secret-key-2026-change-in-prod-9f8e7d6c5b4a"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 720
    MASTER_KEY_SECRET: str = "quantumshield-master-kek-change-in-production-2026-32bytes"
    STORAGE_DIR: str = str(BASE_DIR / "storage")
    ML_ARTIFACTS_DIR: str = str(BASE_DIR / "ml_artifacts")
    CORS_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000"

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


settings = Settings()

Path(settings.STORAGE_DIR).mkdir(parents=True, exist_ok=True)
Path(settings.ML_ARTIFACTS_DIR).mkdir(parents=True, exist_ok=True)
