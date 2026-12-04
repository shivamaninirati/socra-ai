"""
SOCRA AI — Authentication Service

Handles user authentication, registration, password management, and JWT tokens.
Supports both legacy environment-based users and database-backed users.
"""

import hashlib
import hmac
import logging
import re
import secrets
from datetime import UTC, datetime, timedelta

import pyotp
from jose import jwt

from app.core.config import settings

logger = logging.getLogger(__name__)

# Rate limiting: max failed attempts per identifier (and IP) within window
# Defined in settings: LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_MINUTES, LOGIN_LOCKOUT_MINUTES

# PBKDF2-SHA256 password hashing (stdlib only — no extra dependencies).
# Stored format: pbkdf2_sha256$<iterations>$<salt_hex>$<derived_key_hex>
PBKDF2_ALGORITHM = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 600_000

# Password strength requirements
MIN_PASSWORD_LENGTH = 8
PASSWORD_REGEX = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&#])[A-Za-z\d@$!%*?&#]{8,}$"
)


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Hash a plaintext password with a random salt."""
    salt = secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations
    )
    return f"{PBKDF2_ALGORITHM}${iterations}${salt}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a password against a stored hash string."""
    try:
        algorithm, iterations, salt, expected = stored_hash.split("$")
        if algorithm != PBKDF2_ALGORITHM:
            return False
        derived = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations)
        )
        return hmac.compare_digest(derived.hex(), expected)
    except (ValueError, TypeError):
        return False


def validate_password_strength(password: str) -> dict:
    """Validate password meets strength requirements."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return {
            "valid": False,
            "error": f"Password must be at least {MIN_PASSWORD_LENGTH} characters.",
        }
    if not re.search(r"[a-z]", password):
        return {
            "valid": False,
            "error": "Password must contain at least one lowercase letter.",
        }
    if not re.search(r"[A-Z]", password):
        return {
            "valid": False,
            "error": "Password must contain at least one uppercase letter.",
        }
    if not re.search(r"\d", password):
        return {"valid": False, "error": "Password must contain at least one number."}
    if not re.search(r"[@$!%*?&#]", password):
        return {
            "valid": False,
            "error": "Password must contain at least one special character (@$!%*?&#).",
        }
    return {"valid": True}


def validate_email(email: str) -> bool:
    """Basic email format validation."""
    pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    return bool(re.match(pattern, email))


class AuthService:
    """Handles authentication for both legacy and database-backed users."""

    def _get_legacy_users(self):
        """Legacy users provisioned from environment variables."""
        return {
            settings.ADMIN_USERNAME: {
                "password_hash": settings.ADMIN_PASSWORD_HASH,
                "role": "admin",
                "email_verified": True,
                "status": "active",
            },
            settings.ANALYST_USERNAME: {
                "password_hash": settings.ANALYST_PASSWORD_HASH,
                "role": "analyst",
                "email_verified": True,
                "status": "active",
            },
        }

    def _get_db_user(self, identifier: str):
        """Get user from database by email or username."""
        try:
            from app.storage.sqlite_storage import sqlite_storage

            # Try email first, then username
            user = sqlite_storage.get_user_by_email(identifier)
            if not user:
                user = sqlite_storage.get_user_by_username(identifier)
            return user
        except OSError as e:  # sqlite3.OperationalError inherits from OSError
            logger.error("[AuthService] Failed to query database: %s", e)
            return None

    def authenticate(self, username_or_email: str, password: str):
        """Authenticate a user and return JWT token data."""
        logger.info("[AuthService] Login attempt")
        legacy_users = self._get_legacy_users()

        legacy_user = legacy_users.get(username_or_email)

        if legacy_user:
            password_valid = verify_password(password, legacy_user["password_hash"])
            if password_valid:
                return self._create_token_response(
                    username_or_email,
                    legacy_user["role"],
                    legacy_user.get("email_verified", True),
                    legacy_user.get("status", "active"),
                )

        # Check database users
        db_user = self._get_db_user(username_or_email)
        if db_user and verify_password(password, db_user.get("password_hash", "")):
            # Check if email is verified
            if not db_user.get("email_verified", False):
                return {
                    "success": False,
                    "error": "Please verify your email before logging in.",
                    "email_unverified": True,
                    "email": db_user.get("email", ""),
                }

            # Check account status
            if db_user.get("status") != "active":
                return {
                    "success": False,
                    "error": "Account is not active. Please contact support.",
                }

            # Update last login
            try:
                from app.storage.sqlite_storage import sqlite_storage

                sqlite_storage.update_user_last_login(db_user["id"])
            except OSError as e:
                logger.error("[AuthService] Failed to update last login: %s", e)

            # Username may be NULL for accounts registered by email - fall
            # back to the email address so the JWT subject is always the
            # user's real identity (never a generic placeholder).
            token_username = db_user.get("username") or db_user.get("email") or username_or_email
            return self._create_token_response(
                token_username,
                db_user.get("role", "analyst"),
                True,
                "active",
                user_id=db_user.get("id"),
            )

        return None

    def _create_token_response(
        self,
        username: str,
        role: str,
        email_verified: bool,
        status: str,
        user_id: str | None = None,
    ):
        """Create JWT token response."""
        if not email_verified or status != "active":
            return None

        expires_delta = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

        payload = {
            "sub": str(username or "user"),
            "role": role,
            "exp": datetime.now(UTC) + expires_delta,
            "jti": secrets.token_urlsafe(24),
        }
        if user_id:
            payload["user_id"] = user_id
            from app.storage.sqlite_storage import sqlite_storage

            token_version = sqlite_storage.get_user_token_version(user_id)
            if token_version is None:
                return None
            payload["token_version"] = token_version

        token = jwt.encode(
            payload,
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM,
        )
        from app.storage.sqlite_storage import sqlite_storage

        sqlite_storage.create_auth_session(
            token_id=payload["jti"],
            user_id=user_id,
            subject=payload["sub"],
            expires_at=int((datetime.now(UTC) + expires_delta).timestamp()),
        )

        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": int(expires_delta.total_seconds()),
            "username": username,
            "role": role,
        }

    def verify_token(self, token: str):
        """Verify a JWT token and return the payload."""
        try:
            payload = jwt.decode(
                token,
                settings.SECRET_KEY,
                algorithms=[settings.ALGORITHM],
            )
            token_id = payload.get("jti")
            if not token_id:
                return None
            from app.storage.sqlite_storage import sqlite_storage

            if sqlite_storage.is_token_revoked(token_id):
                return None
            user_id = payload.get("user_id")
            if user_id:
                current_version = sqlite_storage.get_user_token_version(user_id)
                if current_version is None or payload.get("token_version") != current_version:
                    return None
            return payload
        except jwt.JWTError:
            return None

    def create_admin_mfa_challenge(self, username, user_id, otp_subject):
        """Create a short-lived signed challenge that is not an access token."""
        now = datetime.now(UTC)
        return jwt.encode(
            {
                "sub": str(username),
                "role": "admin",
                "user_id": user_id,
                "otp_subject": str(otp_subject),
                "purpose": "admin_mfa",
                "exp": now + timedelta(minutes=5),
            },
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM,
        )

    def verify_admin_mfa_challenge(self, challenge):
        try:
            payload = jwt.decode(
                challenge,
                settings.SECRET_KEY,
                algorithms=[settings.ALGORITHM],
            )
            if payload.get("purpose") != "admin_mfa" or payload.get("role") != "admin":
                return None
            if not payload.get("sub") or not payload.get("otp_subject"):
                return None
            if payload.get("user_id"):
                from app.storage.sqlite_storage import sqlite_storage

                user = sqlite_storage.get_user_by_id(payload["user_id"])
                if (
                    not user
                    or user.get("role") != "admin"
                    or user.get("status") != "active"
                    or not user.get("email_verified")
                ):
                    return None
            elif payload.get("sub") != settings.ADMIN_USERNAME:
                return None
            return payload
        except jwt.JWTError:
            return None

    def issue_admin_token_after_mfa(self, challenge_payload):
        user_id = challenge_payload.get("user_id")
        if user_id:
            from app.storage.sqlite_storage import sqlite_storage

            user = sqlite_storage.get_user_by_id(user_id)
            if (
                not user
                or user.get("role") != "admin"
                or user.get("status") != "active"
                or not user.get("email_verified")
            ):
                return None
            username = user.get("username") or user.get("email") or challenge_payload["sub"]
            return self._create_token_response(username, "admin", True, "active", user_id=user_id)
        return self._create_token_response(challenge_payload["sub"], "admin", True, "active")

    def generate_totp_secret(self) -> str:
        """Generate a random TOTP secret key."""
        # pyotp requires RFC 4648 base32 material; URL-safe tokens can contain
        # characters that authenticator apps reject.
        return pyotp.random_base32(length=32)

    def verify_totp(self, user_id: str, otp: str) -> bool:
        """Verify a TOTP code against the user's stored secret."""
        from app.storage.sqlite_storage import sqlite_storage

        user = sqlite_storage.get_user_by_id(user_id)
        if user is None or not user.get("totp_enabled") or not user.get("totp_secret"):
            return False
        try:
            totp = pyotp.TOTP(user["totp_secret"])
            if not totp.verify(otp, valid_window=1):
                return False
            code_hash = hashlib.sha256(str(otp).encode("utf-8")).hexdigest()
            from app.storage.sqlite_storage import sqlite_storage

            return sqlite_storage.consume_totp_code(user_id, code_hash)
        except (ValueError, KeyError):
            return False

    def verify_totp_setup_code(self, user_id: str, secret: str, otp: str) -> bool:
        """Verify an enrollment code and persist replay protection."""
        try:
            if not pyotp.TOTP(secret).verify(str(otp), valid_window=1):
                return False
            code_hash = hashlib.sha256(str(otp).encode("utf-8")).hexdigest()
            from app.storage.sqlite_storage import sqlite_storage

            return sqlite_storage.consume_totp_code(user_id, code_hash)
        except (ValueError, KeyError):
            return False

    def create_totp_challenge(self, username: str, user_id: str) -> str:
        """Create a short-lived signed challenge for TOTP MFA verification."""
        now = datetime.now(UTC)
        return jwt.encode(
            {
                "sub": str(username),
                "role": "user",
                "user_id": user_id,
                "purpose": "totp_mfa",
                "exp": now + timedelta(minutes=5),
            },
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM,
        )

    def verify_totp_challenge(self, challenge: str):
        """Verify a TOTP MFA challenge token."""
        try:
            payload = jwt.decode(
                challenge,
                settings.SECRET_KEY,
                algorithms=[settings.ALGORITHM],
            )
            if payload.get("purpose") != "totp_mfa" or payload.get("role") != "user":
                return None
            if not payload.get("sub") or not payload.get("user_id"):
                return None
            from app.storage.sqlite_storage import sqlite_storage

            user = sqlite_storage.get_user_by_id(payload["user_id"])
            if not user or user.get("status") != "active" or not user.get("email_verified"):
                return None
            return payload
        except jwt.JWTError:
            return None

    def issue_totp_token_after_mfa(self, challenge_payload):
        """Issue access token after successful TOTP verification."""
        user_id = challenge_payload.get("user_id")
        from app.storage.sqlite_storage import sqlite_storage

        user = sqlite_storage.get_user_by_id(user_id)
        if not user or user.get("status") != "active" or not user.get("email_verified"):
            return None
        username = user.get("username") or user.get("email") or challenge_payload["sub"]
        return self._create_token_response(
            username, user.get("role", "analyst"), True, "active", user_id=user_id
        )


auth_service = AuthService()
