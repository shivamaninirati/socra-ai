"""
SOCRA AI — Settings Routes

Provides a single aggregate status endpoint for the Settings page. Every value
is REAL backend state gathered from the live services:

- API: this endpoint responding
- Collector: the standalone collector's runtime status file (never hardcoded)
- WebSocket: live SOC connection registry
- AI/Ollama: the existing AI health probe (service reachable + model installed)
- Database: a real SQLite query + file size

Nothing here is fabricated; when a service is unavailable the payload says so.
"""

import json
import os
import re
import ssl
from pathlib import Path
from typing import Literal
from urllib import request
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.ai.ai_engine import AIEngine
from app.auth.auth_service import auth_service
from app.auth.dependencies import get_current_user, require_admin
from app.core.config import settings
from app.services.audit_service import record_audit
from app.services.collector_status_service import get_collector_runtime_status
from app.services.live_soc_service import live_soc
from app.storage.sqlite_storage import sqlite_storage

router = APIRouter(
    prefix="/settings",
    tags=["Settings"],
    dependencies=[Depends(get_current_user)],
)

ai = AIEngine()


class DatabaseCheckpointRequest(BaseModel):
    mode: Literal["PASSIVE", "FULL", "RESTART", "TRUNCATE"] = "PASSIVE"


class DatabaseRestoreRequest(BaseModel):
    confirm: bool = False
    backup_path: str


class DatabaseRetentionRequest(BaseModel):
    confirm: bool = False
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    batch_size: int | None = Field(default=None, ge=1, le=10000)


class AISettingsRequest(BaseModel):
    ollama_enabled: bool
    local_only_mode: bool
    model: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


@router.get("/ai")
def ai_settings():
    """Return AI status and privacy settings without exposing provider secrets."""
    health = ai.health()
    return {
        **health,
        "ollama_enabled": settings.OLLAMA_ENABLED,
        "local_only_mode": settings.LOCAL_ONLY_MODE,
    }


@router.post("/ai")
def update_ai_settings(body: AISettingsRequest, admin: dict = Depends(require_admin)):
    """Update process-local AI controls; environment configuration remains the restart default."""
    settings.OLLAMA_ENABLED = body.ollama_enabled
    settings.LOCAL_ONLY_MODE = body.local_only_mode
    settings.OLLAMA_MODEL = body.model
    ai._refresh_provider()
    health = ai.health(force=True)
    record_audit(
        "settings.ai.updated",
        admin.get("sub"),
        "ai_provider",
        "ollama",
        {
            "ollama_enabled": body.ollama_enabled,
            "local_only_mode": body.local_only_mode,
            "model": body.model,
        },
    )
    return {
        **health,
        "ollama_enabled": settings.OLLAMA_ENABLED,
        "local_only_mode": settings.LOCAL_ONLY_MODE,
    }


@router.post("/ai/test")
def test_ai_connectivity(admin: dict = Depends(require_admin)):
    """Force a short-timeout provider probe and record only the outcome."""
    health = ai.health(force=True)
    record_audit(
        "settings.ai.connectivity_tested",
        admin.get("sub"),
        "ai_provider",
        "ollama",
        {"available": bool(health.get("available"))},
    )
    return health


@router.get("/database/health")
def database_health(_admin: dict = Depends(require_admin)):
    """Detailed SQLite health data, available only to administrators."""
    return sqlite_storage.database_health()


@router.post("/database/backup")
def database_backup(_admin: dict = Depends(require_admin)):
    """Create and verify an online SQLite backup."""
    try:
        result = sqlite_storage.create_backup()
        record_audit(
            "storage.backup.created",
            _admin.get("sub"),
            "database_backup",
            result.get("created_at"),
            {"size_bytes": result.get("size_bytes")},
        )
        return result
    except (OSError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/database/restore")
def database_restore(
    body: DatabaseRestoreRequest,
    _admin: dict = Depends(require_admin),
):
    """Restore a verified backup with an automatic pre-restore backup."""
    if not body.confirm:
        raise HTTPException(status_code=400, detail="Set confirm=true to restore the database.")
    try:
        result = sqlite_storage.restore_backup(body.backup_path)
        record_audit(
            "storage.backup.restored",
            _admin.get("sub"),
            "database",
            "sqlite",
            {
                "source_backup": Path(body.backup_path).name,
                "pre_restore_backup": result.get("pre_restore_backup"),
            },
        )
        return result
    except (OSError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/database/checkpoint")
def database_checkpoint(
    body: DatabaseCheckpointRequest,
    _admin: dict = Depends(require_admin),
):
    """Checkpoint SQLite WAL; PASSIVE is the default safe mode."""
    try:
        result = sqlite_storage.checkpoint_wal(body.mode)
        record_audit(
            "storage.wal.checkpoint",
            _admin.get("sub"),
            "database",
            "sqlite",
            {"mode": body.mode, "busy": result.get("busy")},
        )
        return result
    except (OSError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/database/retention")
def database_retention(
    body: DatabaseRetentionRequest,
    _admin: dict = Depends(require_admin),
):
    """Archive and prune expired events after explicit administrator confirmation."""
    if not body.confirm:
        raise HTTPException(
            status_code=400,
            detail="Set confirm=true to archive and delete expired event rows.",
        )
    try:
        result = sqlite_storage.archive_and_prune(body.retention_days, body.batch_size)
        record_audit(
            "storage.retention.completed",
            _admin.get("sub"),
            "database",
            "sqlite",
            {
                "retention_days": result.get("retention_days"),
                "archived_rows": result.get("archived_rows"),
                "deleted_rows": result.get("deleted_rows"),
            },
        )
        return result
    except (OSError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/updates/status")
def update_status():
    """Check only the configured trusted release endpoint; never download or install."""
    current = "0.1.0"
    repository = settings.UPDATE_REPOSITORY.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise HTTPException(
            status_code=503, detail="The trusted update repository is misconfigured."
        )
    expected_url = f"https://api.github.com/repos/{repository}/releases/latest"
    url = expected_url
    if settings.APP_ENV in {"development", "test"}:
        configured_url = settings.UPDATE_API_URL.strip()
        parsed = urlparse(configured_url)
        is_github_url = configured_url == expected_url
        is_loopback_test_url = (
            parsed.scheme in {"http", "https"}
            and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
            and bool(parsed.path)
        )
        if not (is_github_url or is_loopback_test_url):
            raise HTTPException(
                status_code=503,
                detail="Development update checks must target the configured GitHub release API or a loopback test server.",
            )
        url = configured_url

    try:
        req = request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "SOCRA-AI-Update-Check",
            },
            method="GET",
        )
        with request.urlopen(req, timeout=8, context=ssl.create_default_context()) as response:
            payload = json.loads(response.read().decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Release metadata must be a JSON object.")
        available = str(payload.get("tag_name") or payload.get("name") or "unknown").lstrip("v")
        release_url = payload.get("html_url")
        expected_release_prefix = f"https://github.com/{repository}/releases/"
        if not isinstance(release_url, str) or not release_url.startswith(expected_release_prefix):
            raise ValueError("Release metadata did not match the configured trusted repository.")
        return {
            "current_version": current,
            "available_version": available,
            "update_available": available != "unknown" and available != current,
            "release_url": release_url,
            "published_at": payload.get("published_at") or None,
            "download_allowed": False,
            "action_required": "Download and installation require explicit user approval outside this endpoint.",
        }
    except (OSError, ValueError) as exc:
        raise HTTPException(
            status_code=502,
            detail="The trusted release endpoint could not be verified; no update was downloaded or installed.",
        ) from exc


@router.get("/status")
def settings_status():
    """Real backend state for the Settings page (API, collector, WS, AI, DB)."""

    # --- Collector: real runtime status (single source of truth) ---
    collector_status = get_collector_runtime_status()

    # --- WebSocket: live connection registry ---
    ws_stats = live_soc.stats()

    # --- AI/Ollama: reuse the existing AI health probe ---
    ai_health = ai.health()
    ai_health.update(
        {
            "ollama_enabled": settings.OLLAMA_ENABLED,
            "local_only_mode": settings.LOCAL_ONLY_MODE,
        }
    )

    # --- Database: real query + file size ---
    db_status = {"status": "ok"}
    try:
        db_status["events"] = sqlite_storage.count()
        db_path = sqlite_storage.db_path
        if db_path and os.path.exists(db_path):
            db_status["size_bytes"] = os.path.getsize(db_path)
    except Exception as exc:  # pragma: no cover - DB failure edge case
        db_status = {
            "status": "error",
            "error": str(exc),
            "detail": "The SQLite database could not be queried.",
        }

    return {
        "api": {"status": "ok", "detail": "API is reachable."},
        "collector": collector_status,
        "websocket": {
            "status": ws_stats.get("status", "Standby"),
            "connected_clients": ws_stats.get("connected_clients", 0),
            "detail": (
                f"{ws_stats.get('connected_clients', 0)} live client(s) connected."
                if ws_stats.get("connected_clients")
                else "No live clients currently connected."
            ),
        },
        "ai": ai_health,
        "database": db_status,
        "version": "0.1.0",
    }


# ---------------------------------------------------------------------------
# TOTP MFA Settings
# ---------------------------------------------------------------------------


class TotpSetupRequest(BaseModel):
    """Request to initiate TOTP setup."""

    password: str


class TotpVerifySetupRequest(BaseModel):
    """Request to verify and enable TOTP."""

    otp: str
    password: str


class TotpDisableRequest(BaseModel):
    """Request to disable TOTP (requires current password)."""

    password: str


@router.get("/mfa/totp/status")
def totp_mfa_status(current_user: dict = Depends(get_current_user)):
    """Get current TOTP MFA status for the authenticated user."""
    user_id = current_user.get("user_id")
    if not user_id:
        raise HTTPException(status_code=401, detail="User ID not found in token.")

    from app.storage.sqlite_storage import sqlite_storage

    user = sqlite_storage.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    return {
        "enabled": user.get("totp_enabled", False),
        "configured": bool(user.get("totp_secret")),
    }


@router.post("/mfa/totp/setup")
def totp_mfa_setup(
    request: TotpSetupRequest,
    current_user: dict = Depends(get_current_user),
):
    """Initiate TOTP setup - generate a new secret and return provisioning URI."""
    user_id = current_user.get("user_id")
    if not user_id:
        raise HTTPException(status_code=401, detail="User ID not found in token.")

    from app.storage.sqlite_storage import sqlite_storage

    user = sqlite_storage.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    from app.auth.auth_service import verify_password

    if not verify_password(request.password, user.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Incorrect password.")

    # Generate new secret
    secret = auth_service.generate_totp_secret()

    # Store secret temporarily (not enabled yet)
    sqlite_storage.update_user_totp(user_id, secret, enabled=False)

    # Generate provisioning URI for authenticator apps
    issuer = "SOCRA AI"
    account = user.get("email") or user.get("username") or user_id
    provisioning_uri = f"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}"

    return {
        "secret": secret,
        "provisioning_uri": provisioning_uri,
        "message": "Scan the QR code with your authenticator app, then verify with a code to enable.",
    }


@router.post("/mfa/totp/verify")
def totp_mfa_verify(
    request: TotpVerifySetupRequest,
    current_user: dict = Depends(get_current_user),
):
    """Verify TOTP code and enable MFA."""
    user_id = current_user.get("user_id")
    if not user_id:
        raise HTTPException(status_code=401, detail="User ID not found in token.")

    from app.storage.sqlite_storage import sqlite_storage

    user = sqlite_storage.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    if not user.get("totp_secret"):
        raise HTTPException(status_code=400, detail="No TOTP setup in progress. Run setup first.")

    from app.auth.auth_service import verify_password

    if not verify_password(request.password, user.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Incorrect password.")

    # Verify the TOTP code with persistent replay protection
    if not auth_service.verify_totp_setup_code(user_id, user["totp_secret"], request.otp):
        raise HTTPException(status_code=400, detail="Invalid authenticator code. Please try again.")

    # Enable TOTP and issue one-time recovery codes.
    sqlite_storage.update_user_totp(user_id, user["totp_secret"], enabled=True)
    recovery_codes = sqlite_storage.create_totp_recovery_codes(user_id)

    record_audit("auth.totp_mfa.enabled", current_user.get("sub"), "user", user_id)

    return {
        "success": True,
        "message": "TOTP MFA enabled successfully. Store the recovery codes securely; they are shown once.",
        "enabled": True,
        "recovery_codes": recovery_codes,
    }


@router.post("/mfa/totp/disable")
def totp_mfa_disable(
    request: TotpDisableRequest,
    current_user: dict = Depends(get_current_user),
):
    """Disable TOTP MFA (requires password confirmation)."""
    user_id = current_user.get("user_id")
    if not user_id:
        raise HTTPException(status_code=401, detail="User ID not found in token.")

    from app.auth.auth_service import verify_password
    from app.storage.sqlite_storage import sqlite_storage

    user = sqlite_storage.get_user_by_id(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    # Verify password
    if not verify_password(request.password, user.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Incorrect password.")

    # Disable TOTP
    sqlite_storage.update_user_totp(user_id, "", enabled=False)

    record_audit("auth.totp_mfa.disabled", current_user.get("sub"), "user", user_id)

    return {
        "success": True,
        "message": "TOTP MFA disabled.",
        "enabled": False,
    }
