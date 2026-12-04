from urllib.parse import urlparse

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # =========================
    # Splunk (optional integration)
    # =========================

    SPLUNK_HOST: str = ""

    SPLUNK_PORT: int = 8089

    SPLUNK_USERNAME: str = ""

    SPLUNK_PASSWORD: str = ""

    # =========================
    # Gemini AI (optional integration)
    # =========================

    GEMINI_API_KEY: str = ""

    # =========================
    # JWT
    # =========================
    # SECRET_KEY is required and validated below — the application refuses to
    # start with a missing, default or weak key (fail closed, never fall back
    # to a hardcoded secret).
    SECRET_KEY: str = ""

    ALGORITHM: str = "HS256"

    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    APP_ENV: str = "development"
    ADMIN_MFA_ENABLED: bool = False
    ADMIN_MFA_EMAIL: str = ""

    # =========================
    # Auth users
    # =========================
    # Credentials live in environment storage (.env) as PBKDF2-SHA256 hashes —
    # never as plaintext. Generate hashes with:
    #   python -c "from app.auth.auth_service import hash_password; print(hash_password('<password>'))"
    ADMIN_USERNAME: str = "admin"

    ADMIN_PASSWORD_HASH: str = ""

    ANALYST_USERNAME: str = "analyst"

    ANALYST_PASSWORD_HASH: str = ""

    # =========================
    # Optional, EXPLICIT admin bootstrap (disabled by default)
    # =========================
    # A database administrator account is ONLY created on a fresh database
    # when BOTH of these variables are configured. There is never an
    # auto-created default admin with a fixed/public password. When
    # BOOTSTRAP_ADMIN_EMAIL is set without BOOTSTRAP_ADMIN_PASSWORD the
    # bootstrap is skipped with a warning (fail safe - never an insecure
    # account). Password is stored as a PBKDF2-SHA256 hash only.
    BOOTSTRAP_ADMIN_EMAIL: str = ""

    BOOTSTRAP_ADMIN_PASSWORD: str = ""

    # =========================
    # Threat Intelligence (Task 22)
    # =========================
    # Optional provider API keys. Providers WITHOUT a key report a real
    # "Provider not configured" state — reputation is never fabricated and
    # keys are never returned to clients.
    VT_API_KEY: str = ""

    ABUSEIPDB_API_KEY: str = ""

    # =========================
    # Ollama (optional integration)
    # =========================
    AI_PROVIDER: str = "ollama"
    OLLAMA_ENABLED: bool = True
    OLLAMA_HOST: str = ""
    OLLAMA_MODEL: str = "llama3:latest"
    OLLAMA_TIMEOUT_SECONDS: int = Field(default=30, ge=5, le=60)
    LOCAL_ONLY_MODE: bool = True
    ALLOW_REMOTE_OLLAMA: bool = False

    # =========================
    # Controlled updates
    # =========================
    UPDATE_REPOSITORY: str = "shivamaninirati/socra-ai"
    UPDATE_API_URL: str = "https://api.github.com/repos/shivamaninirati/socra-ai/releases/latest"

    # =========================
    # SQLite maintenance
    # =========================
    SQLITE_RETENTION_DAYS: int = 90
    SQLITE_ARCHIVE_DIR: str = "archive"
    SQLITE_BACKUP_DIR: str = "backups"
    SQLITE_MAINTENANCE_BATCH_SIZE: int = 1000

    # =========================
    # Optional Windows event channels
    # =========================
    WINDOWS_EXTRA_CHANNELS: str = ""

    # =========================
    # CORS (Task 25)
    # =========================
    # Comma-separated list of allowed browser origins. Local development
    # defaults keep the Vite dev server working; production hosts are added
    # via CORS_ORIGINS in the environment without source-code edits.
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # =========================
    # Rate Limiting (C1 - Persisted to SQLite)
    # =========================
    LOGIN_MAX_ATTEMPTS: int = 5
    LOGIN_WINDOW_MINUTES: int = 15
    LOGIN_LOCKOUT_MINUTES: int = 30

    # =========================
    # Logging
    # =========================

    LOG_LEVEL: str = "INFO"

    LOG_FILE: str = "socra.log"

    LOG_MAX_BYTES: int = 10 * 1024 * 1024

    LOG_BACKUP_COUNT: int = 5

    @field_validator("SECRET_KEY")
    @classmethod
    def _validate_secret_key(cls, value: str) -> str:
        if not value or value in ("change-me-in-production", "socra-ai-secret"):
            raise ValueError(
                "SECRET_KEY must be set to a strong random value "
                "(at least 32 characters). Generate one with: "
                'python -c "import secrets; print(secrets.token_urlsafe(48))"'
            )
        if len(value) < 32:
            raise ValueError(
                "SECRET_KEY is too short — use a strong random value of at least 32 characters."
            )
        return value

    @field_validator("APP_ENV")
    @classmethod
    def _validate_app_environment(cls, value: str) -> str:
        normalized = (value or "").strip().lower()
        if normalized not in {"development", "test", "production"}:
            raise ValueError("APP_ENV must be development, test, or production.")
        return normalized

    @field_validator("ALGORITHM")
    @classmethod
    def _validate_jwt_algorithm(cls, value: str) -> str:
        if value not in {"HS256", "HS384", "HS512"}:
            raise ValueError("ALGORITHM must be HS256, HS384, or HS512.")
        return value

    @field_validator("ACCESS_TOKEN_EXPIRE_MINUTES")
    @classmethod
    def _validate_token_lifetime(cls, value: int) -> int:
        if value < 5 or value > 1440:
            raise ValueError("ACCESS_TOKEN_EXPIRE_MINUTES must be between 5 and 1440.")
        return value

    @model_validator(mode="after")
    def _validate_production_settings(self):
        if self.APP_ENV == "production":
            origins = [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]
            if not origins or "*" in origins:
                raise ValueError(
                    "Production requires explicit CORS_ORIGINS; wildcard origins are not allowed."
                )
            insecure = []
            for origin in origins:
                parsed = urlparse(origin)
                is_loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
                if parsed.scheme != "https" and not is_loopback:
                    insecure.append(origin)
            if insecure:
                raise ValueError(
                    "Production CORS origins must use HTTPS, except loopback development origins."
                )
            if not self.ADMIN_MFA_ENABLED:
                raise ValueError("ADMIN_MFA_ENABLED must be true in production.")
        return self

    class Config:
        env_file = ".env"

        case_sensitive = True


# BaseSettings resolves required values from the environment at runtime.
settings = Settings()
