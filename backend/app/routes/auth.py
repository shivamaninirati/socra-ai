"""
SOCRA AI — Authentication Routes

Handles login, registration, email verification, forgot password, and reset password.
"""

import threading
import time
from collections import defaultdict, deque
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.auth.auth_service import (
    auth_service,
    hash_password,
    validate_email,
    validate_password_strength,
)
from app.auth.dependencies import get_current_user, require_admin
from app.core.config import settings
from app.core.logger import get_module_logger
from app.services.audit_service import record_audit
from app.services.email_service import email_service
from app.services.otp_service import otp_service

logger = get_module_logger("routes.auth")


class RoleUpdateRequest(BaseModel):
    role: Literal["soc_manager", "tier1_analyst", "tier2_analyst", "read_only_auditor"]


class AdminMFAVerifyRequest(BaseModel):
    challenge_token: str
    otp: str


class TotpMFAVerifyRequest(BaseModel):
    challenge_token: str
    otp: str


class TotpRecoveryVerifyRequest(BaseModel):
    challenge_token: str
    recovery_code: str


router = APIRouter(tags=["Authentication"])


@router.post("/logout")
def logout(current_user: dict = Depends(get_current_user)):
    """Revoke the caller's current access token until it expires."""
    token_id = current_user.get("jti")
    expires_at = current_user.get("exp")
    if not token_id or not expires_at:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session")

    try:
        from app.storage.sqlite_storage import sqlite_storage

        sqlite_storage.revoke_token(token_id, expires_at)
    except Exception as exc:
        logger.error("Could not revoke access token during logout: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Logout could not be completed. Please retry.",
        ) from exc

    record_audit(
        "auth.logout",
        current_user.get("user_id") or current_user.get("sub"),
        "session",
        token_id,
    )
    return {"success": True, "message": "You have been logged out."}


@router.get("/users")
def list_users(_admin: dict = Depends(require_admin)):
    """List account identity and role fields for administrator role management."""
    from app.storage.sqlite_storage import sqlite_storage

    return {"success": True, "users": sqlite_storage.list_users_for_admin()}


@router.get("/audit-logs")
def audit_logs(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    _admin: dict = Depends(require_admin),
):
    """Read append-only security and SOC action records."""
    from app.storage.sqlite_storage import sqlite_storage

    return {"success": True, **sqlite_storage.get_audit_events(page, page_size)}


@router.get("/sessions")
def list_my_sessions(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
):
    """List this account's session metadata without exposing bearer tokens."""
    from app.storage.sqlite_storage import sqlite_storage

    return {
        "success": True,
        **sqlite_storage.list_auth_sessions(
            current_user.get("user_id"), current_user.get("sub"), page, page_size
        ),
    }


@router.get("/sessions/admin")
def list_all_sessions(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=100),
    _admin: dict = Depends(require_admin),
):
    """Administrator view of active and historical sessions."""
    from app.storage.sqlite_storage import sqlite_storage

    return {
        "success": True,
        **sqlite_storage.list_auth_sessions(None, "", page, page_size, include_all=True),
    }


@router.delete("/sessions/{token_id}")
def revoke_session(token_id: str, current_user: dict = Depends(get_current_user)):
    """Revoke one owned session; administrators may revoke any session."""
    from app.storage.sqlite_storage import sqlite_storage

    revoked = sqlite_storage.revoke_auth_session(
        token_id,
        current_user.get("user_id"),
        current_user.get("sub"),
        allow_admin=current_user.get("role") == "admin",
    )
    if not revoked:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    record_audit("auth.session.revoked", current_user.get("sub"), "session", token_id)
    return {"success": True, "revoked": True}


@router.patch("/users/{user_id}/role")
def change_user_role(
    user_id: str, request: RoleUpdateRequest, _admin: dict = Depends(require_admin)
):
    """Assign a least-privilege SOC role; existing user tokens are revoked."""
    from app.storage.sqlite_storage import sqlite_storage

    if not sqlite_storage.update_user_role(user_id, request.role):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    record_audit(
        "auth.role.changed",
        _admin.get("sub"),
        "user",
        user_id,
        {"role": request.role},
    )
    return {"success": True, "role": request.role, "sessions_revoked": True}


# ---------------------------------------------------------------------------
# Rate limiting (brute-force protection) - now persisted to SQLite (C1)
# ---------------------------------------------------------------------------

# Registration rate limiting (kept in-memory - less critical)
REGISTER_MAX_PER_IP = 3
REGISTER_WINDOW_SECONDS = 3600  # 1 hour

_register_attempts: defaultdict[str, deque[float]] = defaultdict(deque)
_register_lock = threading.Lock()


def _register_check_rate_limit(ip: str) -> bool:
    now = time.monotonic()
    with _register_lock:
        window = _register_attempts[ip]
        while window and window[0] <= now - REGISTER_WINDOW_SECONDS:
            window.popleft()
        if len(window) >= REGISTER_MAX_PER_IP:
            return False
        window.append(now)
        return True


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------


class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(BaseModel):
    full_name: str
    email: str
    password: str
    confirm_password: str


class VerifyEmailRequest(BaseModel):
    email: str
    otp: str


class ResendVerificationRequest(BaseModel):
    email: str


class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    email: str
    otp: str
    new_password: str
    confirm_password: str


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------


@router.post("/login")
def login(request: LoginRequest, http_request: Request):
    """Authenticate a user and return a JWT access token."""
    client_ip = http_request.client.host if http_request.client else "unknown"
    identifier = request.username.strip().lower()

    # Check persisted rate limit (identifier + IP)
    from app.storage.sqlite_storage import sqlite_storage

    failed_count = sqlite_storage.get_failed_login_attempts(
        identifier, client_ip, settings.LOGIN_WINDOW_MINUTES
    )
    if failed_count >= settings.LOGIN_MAX_ATTEMPTS:
        logger.warning("Login rate limit reached: user=%s ip=%s", request.username, client_ip)
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "success": False,
                "error": "Too many login attempts. Please try again later.",
            },
        )

    result = auth_service.authenticate(request.username, request.password)

    if result is None:
        sqlite_storage.record_login_attempt(identifier, client_ip, success=False)
        record_audit("auth.login.failed", identifier, "login", client_ip)
        logger.warning("Failed login attempt: user=%s ip=%s", request.username, client_ip)
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"success": False, "error": "Invalid username or password."},
        )

    # Record successful login attempt
    sqlite_storage.record_login_attempt(identifier, client_ip, success=True)

    # Handle email unverified response
    if isinstance(result, dict) and result.get("email_unverified"):
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=result,
        )

    # Check for TOTP MFA for non-admin users (database users)
    user_id = result.get("user_id")
    if user_id and result.get("role") != "admin":
        from app.storage.sqlite_storage import sqlite_storage

        user = sqlite_storage.get_user_by_id(user_id)
        if user and user.get("totp_enabled"):
            # Create TOTP challenge token
            challenge = auth_service.create_totp_challenge(result.get("username"), user_id)
            record_audit("auth.totp_mfa.challenge", result.get("username"), "login", client_ip)
            return {
                "success": True,
                "mfa_required": True,
                "mfa_type": "totp",
                "challenge_token": challenge,
                "message": "Enter your authenticator app code to complete sign-in.",
            }

    if result.get("role") == "admin" and settings.ADMIN_MFA_ENABLED:
        from app.storage.sqlite_storage import sqlite_storage

        access_payload = auth_service.verify_token(result.get("access_token", ""))
        if not access_payload:
            raise HTTPException(
                status_code=503, detail="Administrator verification could not start."
            )
        sqlite_storage.revoke_token(access_payload["jti"], access_payload["exp"])
        user_id = access_payload.get("user_id")
        user_record = sqlite_storage.get_user_by_id(user_id) if user_id else None
        recipient = user_record.get("email") if user_record else settings.ADMIN_MFA_EMAIL
        if not recipient:
            raise HTTPException(
                status_code=503,
                detail="Administrator MFA is enabled but no verification email is configured.",
            )
        if settings.APP_ENV.lower() == "production" and (
            not email_service.smtp_username or not email_service.smtp_password
        ):
            raise HTTPException(
                status_code=503,
                detail="Administrator MFA requires working SMTP configuration in production.",
            )
        otp_subject = user_id or f"legacy-admin:{result.get('username')}"
        if not otp_service.can_resend(otp_subject, "ADMIN_MFA"):
            raise HTTPException(
                status_code=429,
                detail="A verification code was recently sent. Please wait before retrying.",
            )
        try:
            otp = otp_service.create_otp(otp_subject, "ADMIN_MFA")
            if not email_service.send_admin_mfa_otp(recipient, otp):
                otp_service.invalidate_all(otp_subject, "ADMIN_MFA")
                raise RuntimeError("MFA message delivery failed")
        except Exception as exc:
            logger.error("Could not send administrator verification code: %s", exc)
            raise HTTPException(
                status_code=503, detail="Administrator verification could not be sent."
            ) from exc

        challenge = auth_service.create_admin_mfa_challenge(
            result.get("username"), user_id, otp_subject
        )
        record_audit("auth.admin_mfa.challenge", result.get("username"), "login", client_ip)
        masked = (
            recipient[:1] + "***@" + recipient.split("@")[-1]
            if "@" in recipient
            else "configured address"
        )
        return {
            "success": True,
            "mfa_required": True,
            "challenge_token": challenge,
            "message": f"Enter the sign-in code sent to {masked}.",
        }

    record_audit(
        "auth.login.succeeded",
        result.get("username"),
        "session",
        result.get("username"),
    )
    return {"success": True, **result}


@router.post("/login/verify-mfa")
def verify_admin_mfa(request: AdminMFAVerifyRequest):
    """Complete an administrator login challenge and issue the access token."""
    challenge = auth_service.verify_admin_mfa_challenge(request.challenge_token)
    if not challenge:
        raise HTTPException(status_code=401, detail="Invalid or expired sign-in challenge.")
    # Administrator MFA uses the email OTP sent during /login. TOTP is a
    # separate user-controlled factor handled by /login/verify-totp.
    result = otp_service.verify_otp(challenge["otp_subject"], "ADMIN_MFA", request.otp)
    if not result:
        record_audit("auth.admin_mfa.failed", challenge.get("sub"), "login", challenge.get("sub"))
        raise HTTPException(status_code=401, detail="Invalid or expired sign-in code.")
    token_response = auth_service.issue_admin_token_after_mfa(challenge)
    otp_service.invalidate_all(challenge["otp_subject"], "ADMIN_MFA")
    if not token_response:
        raise HTTPException(status_code=401, detail="Administrator access could not be verified.")
    record_audit(
        "auth.admin_mfa.succeeded",
        challenge.get("sub"),
        "session",
        challenge.get("sub"),
    )
    return {"success": True, **token_response}


@router.post("/login/verify-totp")
def verify_totp_mfa(request: TotpMFAVerifyRequest, http_request: Request):
    """Complete a TOTP MFA login challenge and issue the access token."""
    challenge = auth_service.verify_totp_challenge(request.challenge_token)
    if not challenge:
        raise HTTPException(status_code=401, detail="Invalid or expired TOTP challenge.")
    from app.storage.sqlite_storage import sqlite_storage

    identifier = f"totp:{challenge['user_id']}"
    client_ip = http_request.client.host if http_request.client else "unknown"
    if (
        sqlite_storage.get_failed_login_attempts(
            identifier, client_ip, settings.LOGIN_WINDOW_MINUTES
        )
        >= settings.LOGIN_MAX_ATTEMPTS
    ):
        raise HTTPException(
            status_code=429, detail="Too many MFA attempts. Please try again later."
        )
    if not auth_service.verify_totp(challenge["user_id"], request.otp):
        sqlite_storage.record_login_attempt(identifier, client_ip, success=False)
        record_audit("auth.totp_mfa.failed", challenge.get("sub"), "login", challenge.get("sub"))
        raise HTTPException(status_code=401, detail="Invalid or expired authenticator code.")
    sqlite_storage.record_login_attempt(identifier, client_ip, success=True)
    token_response = auth_service.issue_totp_token_after_mfa(challenge)
    if not token_response:
        raise HTTPException(status_code=401, detail="Access could not be verified.")
    record_audit("auth.totp_mfa.succeeded", challenge.get("sub"), "session", challenge.get("sub"))
    return {"success": True, **token_response}


@router.post("/login/verify-totp-recovery")
def verify_totp_recovery(request: TotpRecoveryVerifyRequest):
    """Complete a TOTP challenge using a one-time recovery code."""
    challenge = auth_service.verify_totp_challenge(request.challenge_token)
    if not challenge:
        raise HTTPException(status_code=401, detail="Invalid or expired TOTP challenge.")
    from app.storage.sqlite_storage import sqlite_storage

    if not sqlite_storage.consume_totp_recovery_code(
        challenge["user_id"], request.recovery_code.strip().upper().replace(" ", "")
    ):
        record_audit(
            "auth.totp_recovery.failed",
            challenge.get("sub"),
            "login",
            challenge.get("sub"),
        )
        raise HTTPException(status_code=401, detail="Invalid or already-used recovery code.")
    token_response = auth_service.issue_totp_token_after_mfa(challenge)
    if not token_response:
        raise HTTPException(status_code=401, detail="Access could not be verified.")
    record_audit(
        "auth.totp_recovery.succeeded",
        challenge.get("sub"),
        "session",
        challenge.get("sub"),
    )
    return {"success": True, **token_response}


# ---------------------------------------------------------------------------
# Register
# ---------------------------------------------------------------------------


@router.post("/register")
def register(request: RegisterRequest, http_request: Request):
    """Register a new user account."""
    client_ip = http_request.client.host if http_request.client else "unknown"

    # Rate limit check
    if not _register_check_rate_limit(client_ip):
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "success": False,
                "error": "Too many registration attempts. Please try again later.",
            },
        )

    # Validate inputs
    if not request.full_name.strip():
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"success": False, "error": "Full name is required."},
        )

    if not validate_email(request.email):
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"success": False, "error": "Invalid email format."},
        )

    if request.password != request.confirm_password:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"success": False, "error": "Passwords do not match."},
        )

    password_check = validate_password_strength(request.password)
    if not password_check["valid"]:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"success": False, "error": password_check["error"]},
        )

    # Avoid exposing whether an address has an account. If it is still waiting
    # for verification, re-send its code without creating a duplicate account.
    try:
        from app.storage.sqlite_storage import sqlite_storage

        existing = sqlite_storage.get_user_by_email(request.email.lower().strip())
        if existing:
            if not existing.get("email_verified"):
                try:
                    otp_subject = existing["id"]
                    if otp_service.can_resend(otp_subject, "EMAIL_VERIFICATION"):
                        otp = otp_service.create_otp(otp_subject, "EMAIL_VERIFICATION")
                        if not email_service.send_verification_otp(
                            existing["email"], otp, existing.get("full_name", "")
                        ):
                            otp_service.invalidate_all(otp_subject, "EMAIL_VERIFICATION")
                            return JSONResponse(
                                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                                content={
                                    "success": False,
                                    "error": "Verification email could not be delivered. Please try again later.",
                                },
                            )
                except Exception as resend_error:
                    logger.warning("Could not resend account verification email: %s", resend_error)
            return {
                "success": True,
                "message": "If this address needs verification, a code has been sent. If the account is already active, sign in or reset your password.",
                "email": request.email.lower().strip(),
            }
    except Exception as e:
        logger.error("Failed to check existing user: %s", e)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "success": False,
                "error": "Registration failed. Please try again.",
            },
        )

    # Create user
    try:
        user = sqlite_storage.create_user(
            email=request.email.lower().strip(),
            full_name=request.full_name.strip(),
            password_hash=hash_password(request.password),
            status="pending_verification",
        )
        if not user:
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "success": False,
                    "error": "Registration failed. Please try again.",
                },
            )
    except Exception as e:
        logger.error("Failed to create user: %s", e)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "success": False,
                "error": "Registration failed. Please try again.",
            },
        )

    # Generate and send OTP
    email_delivered = False
    try:
        otp = otp_service.create_otp(user["id"], "EMAIL_VERIFICATION")
        email_delivered = email_service.send_verification_otp(
            user["email"], otp, user.get("full_name", "")
        )
        if not email_delivered:
            otp_service.invalidate_all(user["id"], "EMAIL_VERIFICATION")
    except Exception as e:
        logger.error("Failed to send verification email: %s", e)
        otp_service.invalidate_all(user["id"], "EMAIL_VERIFICATION")

    record_audit("auth.registration.created", user["id"], "user", user["id"])

    if not email_delivered:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "success": False,
                "error": "Verification email delivery is not configured. Please contact the administrator.",
            },
        )

    return {
        "success": True,
        "message": "If this address needs verification, a code has been sent. If the account is already active, sign in or reset your password.",
        "email": user["email"],
    }


# ---------------------------------------------------------------------------
# Verify Email
# ---------------------------------------------------------------------------


@router.post("/verify-email")
def verify_email(request: VerifyEmailRequest):
    """Verify email with OTP code."""
    if not request.email or not request.otp:
        return {"success": False, "error": "Email and verification code are required."}

    # Get user by email
    try:
        from app.storage.sqlite_storage import sqlite_storage

        user = sqlite_storage.get_user_by_email(request.email.lower().strip())
        if not user:
            return {"success": False, "error": "Invalid or expired verification code."}

        if user.get("email_verified"):
            return {"success": False, "error": "Invalid or expired verification code."}

        if user.get("status") != "pending_verification":
            return {"success": False, "error": "Invalid or expired verification code."}
    except Exception as e:
        logger.error("Failed to get user for verification: %s", e)
        return {"success": False, "error": "Verification failed. Please try again."}

    # Verify OTP
    result = otp_service.verify_otp(user["id"], "EMAIL_VERIFICATION", request.otp)
    if not result["success"]:
        return {
            "success": False,
            "error": result.get("error") or "Invalid or expired verification code.",
        }

    # Activate account
    try:
        sqlite_storage.activate_user(user["id"])
    except Exception as e:
        logger.error("Failed to activate user: %s", e)
        return {
            "success": False,
            "error": "Failed to activate account. Please try again.",
        }

    # Invalidate used OTPs
    otp_service.invalidate_all(user["id"], "EMAIL_VERIFICATION")

    record_audit("auth.email.verified", user["id"], "user", user["id"])

    return {
        "success": True,
        "message": "Email verified successfully. You can now log in.",
    }


# ---------------------------------------------------------------------------
# Resend Verification
# ---------------------------------------------------------------------------


@router.post("/resend-verification")
def resend_verification(request: ResendVerificationRequest):
    """Resend email verification OTP."""
    if not request.email:
        return {"success": False, "error": "Email is required."}

    try:
        from app.storage.sqlite_storage import sqlite_storage

        user = sqlite_storage.get_user_by_email(request.email.lower().strip())
        if user and not user.get("email_verified"):
            if otp_service.can_resend(user["id"], "EMAIL_VERIFICATION"):
                otp = otp_service.create_otp(user["id"], "EMAIL_VERIFICATION")
                if not email_service.send_verification_otp(
                    user["email"], otp, user.get("full_name", "")
                ):
                    otp_service.invalidate_all(user["id"], "EMAIL_VERIFICATION")

    except Exception as e:
        logger.error("Failed to resend verification: %s", e)

    # Always return success to prevent email enumeration
    return {
        "success": True,
        "message": "If an account exists with this email, a verification code has been sent.",
    }


# ---------------------------------------------------------------------------
# Forgot Password
# ---------------------------------------------------------------------------


@router.post("/forgot-password")
def forgot_password(request: ForgotPasswordRequest):
    """Send password reset OTP to email."""
    if not request.email:
        return {"success": False, "error": "Email is required."}

    delivery_attempted = False
    delivery_failed = False
    try:
        from app.storage.sqlite_storage import sqlite_storage

        user = sqlite_storage.get_user_by_email(request.email.lower().strip())
        if user and otp_service.can_resend(user["id"], "PASSWORD_RESET"):
            otp = otp_service.create_otp(user["id"], "PASSWORD_RESET")
            delivery_attempted = True
            if not email_service.send_password_reset_otp(
                user["email"], otp, user.get("full_name", "")
            ):
                otp_service.invalidate_all(user["id"], "PASSWORD_RESET")
                delivery_failed = True

    except Exception as e:
        logger.error("Failed to process forgot password: %s", e)
        delivery_failed = True

    if delivery_attempted and delivery_failed:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "success": False,
                "error": "Password reset email could not be delivered. Please try again later.",
            },
        )
    return {
        "success": True,
        "message": "If an account exists with this email, a reset code has been sent.",
    }


# ---------------------------------------------------------------------------
# Reset Password
# ---------------------------------------------------------------------------


@router.post("/reset-password")
def reset_password(request: ResetPasswordRequest):
    """Reset password using OTP verification."""
    if not request.email or not request.otp or not request.new_password:
        return {"success": False, "error": "All fields are required."}

    if request.new_password != request.confirm_password:
        return {"success": False, "error": "Passwords do not match."}

    password_check = validate_password_strength(request.new_password)
    if not password_check["valid"]:
        return {"success": False, "error": password_check["error"]}

    try:
        from app.storage.sqlite_storage import sqlite_storage

        user = sqlite_storage.get_user_by_email(request.email.lower().strip())
        if not user:
            return {"success": False, "error": "Invalid or expired reset code."}

        # Verify OTP
        result = otp_service.verify_otp(user["id"], "PASSWORD_RESET", request.otp)
        if not result["success"]:
            return {"success": False, "error": "Invalid or expired reset code."}

        # Update password
        new_hash = hash_password(request.new_password)
        sqlite_storage.update_user_password(user["id"], new_hash)

        # Invalidate all reset OTPs
        otp_service.invalidate_all(user["id"], "PASSWORD_RESET")

    except Exception as e:
        logger.error("Failed to reset password: %s", e)
        return {
            "success": False,
            "error": "Failed to reset password. Please try again.",
        }

    record_audit("auth.password.reset", user["id"], "user", user["id"])
    return {
        "success": True,
        "message": "Password reset successful. You can now log in.",
    }
