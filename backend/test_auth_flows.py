import uuid

import pyotp
from starlette.requests import Request

from app.auth.auth_service import auth_service
from app.routes import auth as auth_routes
from app.storage.sqlite_storage import sqlite_storage


def _request(client_host: str = "127.0.0.1"):
    return Request(
        {
            "type": "http",
            "headers": [],
            "client": (client_host, 12345),
            "method": "POST",
            "path": "/",
        }
    )


def test_registration_email_verification_and_password_reset(monkeypatch):
    suffix = uuid.uuid4().hex
    email = f"flow-{suffix}@example.com"
    sent = {}

    def capture_verification(recipient, otp, full_name=""):
        sent["verification"] = otp
        return True

    def capture_reset(recipient, otp, full_name=""):
        sent["reset"] = otp
        return True

    monkeypatch.setattr(auth_routes.email_service, "send_verification_otp", capture_verification)
    monkeypatch.setattr(auth_routes.email_service, "send_password_reset_otp", capture_reset)

    result = auth_routes.register(
        auth_routes.RegisterRequest(
            full_name="Flow Test",
            email=email,
            password="StrongPass!123",
            confirm_password="StrongPass!123",
        ),
        _request(),
    )
    assert result["success"] is True

    user = sqlite_storage.get_user_by_email(email)
    assert user is not None
    assert user["status"] == "pending_verification"

    verified = auth_routes.verify_email(
        auth_routes.VerifyEmailRequest(email=email, otp=sent["verification"])
    )
    assert verified["success"] is True
    replay = auth_routes.verify_email(
        auth_routes.VerifyEmailRequest(email=email, otp=sent["verification"])
    )
    assert replay["success"] is False

    forgot = auth_routes.forgot_password(auth_routes.ForgotPasswordRequest(email=email))
    assert forgot["success"] is True
    assert "reset" in sent

    reset = auth_routes.reset_password(
        auth_routes.ResetPasswordRequest(
            email=email,
            otp=sent["reset"],
            new_password="NewStrong!123",
            confirm_password="NewStrong!123",
        )
    )
    assert reset["success"] is True


def test_totp_setup_replay_and_recovery_one_time():
    suffix = uuid.uuid4().hex
    user_id = f"totp-flow-{suffix}"
    secret = pyotp.random_base32()
    code = pyotp.TOTP(secret).now()

    assert auth_service.verify_totp_setup_code(user_id, secret, code)
    assert not auth_service.verify_totp_setup_code(user_id, secret, code)

    recovery = sqlite_storage.create_totp_recovery_codes(user_id)
    assert len(recovery) == 10
    assert sqlite_storage.consume_totp_recovery_code(user_id, recovery[0])
    assert not sqlite_storage.consume_totp_recovery_code(user_id, recovery[0])


def test_login_throttle_counts_failures():
    identifier = f"throttle-{uuid.uuid4().hex}"
    for _ in range(5):
        sqlite_storage.record_login_attempt(identifier, "127.0.0.1", success=False)

    assert sqlite_storage.get_failed_login_attempts(identifier, "127.0.0.1", 15) >= 5

    result = auth_routes.login(
        auth_routes.LoginRequest(username=identifier, password="wrong-password"),
        _request(),
    )
    assert getattr(result, "status_code", None) == 429
