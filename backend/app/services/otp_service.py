"""
SOCRA AI — OTP Service

Handles OTP generation, hashing, verification, and lifecycle management.
OTPs are never stored in plaintext — only secure hashes are persisted.
"""

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta

# Route through the SOCRA logger tree (console + rotating file handlers) so
# OTP lifecycle messages are actually visible; the bare root logger has no
# INFO handler under uvicorn and would drop them.
from app.core.logger import get_module_logger

logger = get_module_logger("services.otp_service")

# OTP configuration
OTP_LENGTH = 6
OTP_EXPIRY_MINUTES = 10
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_COOLDOWN_SECONDS = 60


def generate_otp() -> str:
    """Generate a cryptographically secure 6-digit OTP."""
    return f"{secrets.randbelow(10**OTP_LENGTH):0{OTP_LENGTH}d}"


def hash_otp(otp: str) -> str:
    """Hash an OTP using SHA-256 for secure storage."""
    return hashlib.sha256(otp.encode("utf-8")).hexdigest()


def verify_otp_hash(otp: str, otp_hash: str) -> bool:
    """Constant-time comparison of OTP against stored hash."""
    computed = hash_otp(otp)
    return hmac.compare_digest(computed, otp_hash)


class OTPService:
    """Manages OTP lifecycle using durable, hashed SQLite records."""

    def create_otp(self, user_id: str, purpose: str) -> str:
        """Create a new OTP for a user and purpose. Returns the plaintext OTP."""
        otp = generate_otp()
        otp_hash_val = hash_otp(otp)
        now = datetime.now(UTC)
        expires_at = now + timedelta(minutes=OTP_EXPIRY_MINUTES)

        from app.storage.sqlite_storage import sqlite_storage

        sqlite_storage.create_auth_otp(
            str(user_id),
            purpose,
            otp_hash_val,
            expires_at.isoformat(),
            now.isoformat(),
        )

        logger.info("[OTPService] OTP created purpose=%s", purpose)
        return otp

    def verify_otp(self, user_id: str, purpose: str, otp: str) -> dict:
        """Verify an OTP. Returns {success, error?, message?}."""
        from app.storage.sqlite_storage import sqlite_storage

        result = sqlite_storage.verify_auth_otp(
            str(user_id), purpose, hash_otp(otp), OTP_MAX_ATTEMPTS
        )
        if result.get("success"):
            logger.info("[OTPService] OTP verified purpose=%s", purpose)
        return result

    def can_resend(self, user_id: str, purpose: str) -> bool:
        """Check if OTP can be resent (resend cooldown)."""
        return self.get_remaining_cooldown(user_id, purpose) == 0

    def get_remaining_cooldown(self, user_id: str, purpose: str) -> int:
        """Get remaining seconds before resend is allowed."""
        from app.storage.sqlite_storage import sqlite_storage

        return sqlite_storage.auth_otp_cooldown_remaining(
            str(user_id), purpose, OTP_RESEND_COOLDOWN_SECONDS
        )

    def invalidate_all(self, user_id: str, purpose: str | None = None):
        """Invalidate all OTPs for a user (optionally filtered by purpose)."""
        from app.storage.sqlite_storage import sqlite_storage

        sqlite_storage.invalidate_auth_otps(str(user_id), purpose)

    def cleanup_expired(self):
        """Remove expired OTP records."""
        from app.storage.sqlite_storage import sqlite_storage

        sqlite_storage.cleanup_expired_auth_otps()


otp_service = OTPService()
