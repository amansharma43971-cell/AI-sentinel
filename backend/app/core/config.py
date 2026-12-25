"""Application configuration loaded strictly from environment variables."""

from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path
from typing import List, Optional

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parents[2]
ENV_PATH = BACKEND_DIR / ".env"

load_dotenv(dotenv_path=ENV_PATH, override=False)

logger = logging.getLogger(__name__)


def _parse_bool(value: Optional[str], default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_list(value: Optional[str], default: List[str]) -> List[str]:
    if not value:
        return default
    return [item.strip() for item in value.split(",") if item.strip()]


class Settings:
    """Centralized production-oriented configuration."""

    def __init__(self) -> None:
        self.APP_NAME: str = os.getenv("APP_NAME", "AI Sentinel")
        self.APP_VERSION: str = os.getenv("APP_VERSION", "2.0.0")
        self.APP_ENV: str = os.getenv("APP_ENV", "development")
        self.DEBUG: bool = _parse_bool(os.getenv("DEBUG"), default=False)
        self.LOG_LEVEL: str = os.getenv("LOG_LEVEL", "DEBUG" if self.DEBUG else "INFO").upper()

        raw_secret = os.getenv("SECRET_KEY", "").strip()
        if not raw_secret or raw_secret.startswith("CHANGE_ME"):
            raw_secret = secrets.token_urlsafe(48)
            logger.warning(
                "SECRET_KEY is not configured; generated an ephemeral runtime key. "
                "Set SECRET_KEY in backend/.env for persistent JWT sessions."
            )
        self.SECRET_KEY: str = raw_secret
        self.ALGORITHM: str = "HS256"
        self.ACCESS_TOKEN_EXPIRE_MINUTES: int = int(
            os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60")
        )
        self.REFRESH_TOKEN_EXPIRE_DAYS: int = int(
            os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7")
        )
        self.MAX_FAILED_LOGIN_ATTEMPTS: int = int(
            os.getenv("MAX_FAILED_LOGIN_ATTEMPTS", "5")
        )
        self.LOCKOUT_MINUTES: int = int(
            os.getenv("LOCKOUT_MINUTES", "15")
        )
        self.ALLOW_PUBLIC_REGISTRATION: bool = _parse_bool(
            os.getenv("ALLOW_PUBLIC_REGISTRATION"), default=False
        )

        # Optional initial admin bootstrap from env vars ONLY (never hardcoded)
        self.ADMIN_USERNAME: str = os.getenv("ADMIN_USERNAME", "admin").strip()
        self.ADMIN_EMAIL: str = os.getenv("ADMIN_EMAIL", "admin@aisentinel.local").strip()
        self.ADMIN_PASSWORD: str = os.getenv("ADMIN_PASSWORD", "").strip()

        # Database (SQLite local dev default, PostgreSQL-ready URL)
        raw_db_url = os.getenv("DATABASE_URL", "").strip()
        if not raw_db_url:
            db_file = (BACKEND_DIR / "ai_sentinel.db").resolve()
            self.DATABASE_URL: str = f"sqlite:///{db_file}"
        elif raw_db_url.startswith("sqlite:///./"):
            rel = raw_db_url.replace("sqlite:///./", "", 1)
            self.DATABASE_URL = f"sqlite:///{(BACKEND_DIR / rel).resolve()}"
        else:
            self.DATABASE_URL = raw_db_url

        # CORS
        self.CORS_ORIGINS: List[str] = _parse_list(
            os.getenv("CORS_ORIGINS"),
            default=[
                "http://localhost:5173",
                "http://127.0.0.1:5173",
                "http://localhost:4173",
                "http://127.0.0.1:4173",
            ],
        )

        # Upload restrictions (large enough for real CIC-IDS2017 CSVs)
        self.MAX_UPLOAD_SIZE_MB: int = int(os.getenv("MAX_UPLOAD_SIZE_MB", "100"))
        self.MAX_UPLOAD_BYTES: int = self.MAX_UPLOAD_SIZE_MB * 1024 * 1024
        self.ALLOWED_UPLOAD_EXTENSIONS: List[str] = [
            ext.lower()
            for ext in _parse_list(
                os.getenv("ALLOWED_UPLOAD_EXTENSIONS"), default=[".csv"]
            )
        ]

        # Authorized Network Monitoring
        self.DEFAULT_NETWORK_INTERFACE: str = os.getenv(
            "DEFAULT_NETWORK_INTERFACE", ""
        ).strip()
        self.FLOW_IDLE_TIMEOUT_SECONDS: float = float(
            os.getenv("FLOW_IDLE_TIMEOUT_SECONDS", "5.0")
        )
        self.PACKET_EVENT_BUFFER_MAX: int = int(
            os.getenv("PACKET_EVENT_BUFFER_MAX", "2000")
        )

        # Optional SMTP email notifications (disabled unless fully configured)
        self.SMTP_HOST: str = os.getenv("SMTP_HOST", "").strip()
        self.SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
        self.SMTP_USER: str = os.getenv("SMTP_USER", "").strip()
        self.SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "").strip()
        self.SMTP_FROM: str = os.getenv("SMTP_FROM", "").strip() or self.SMTP_USER
        self.SMTP_USE_TLS: bool = _parse_bool(os.getenv("SMTP_USE_TLS"), default=True)

        # Paths
        self.BACKEND_DIR: Path = BACKEND_DIR
        self.MODEL_DIR: Path = self._resolve_dir(os.getenv("MODEL_DIR", "./saved_models"))
        self.DATASET_DIR: Path = self._resolve_dir(os.getenv("DATASET_DIR", "./datasets"))
        self.UPLOAD_DIR: Path = self.DATASET_DIR / "uploads"
        self.REPORTS_DIR: Path = self._resolve_dir(os.getenv("REPORTS_DIR", "./reports"))

        for directory in (
            self.MODEL_DIR,
            self.DATASET_DIR,
            self.UPLOAD_DIR,
            self.REPORTS_DIR,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    @property
    def smtp_configured(self) -> bool:
        return bool(self.SMTP_HOST and self.SMTP_USER and self.SMTP_PASSWORD and self.SMTP_FROM)

    @staticmethod
    def _resolve_dir(path_str: str) -> Path:
        p = Path(path_str)
        if p.is_absolute():
            return p
        return (BACKEND_DIR / p).resolve()


settings = Settings()
