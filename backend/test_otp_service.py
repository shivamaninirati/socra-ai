import sqlite3
import uuid

from app.services.otp_service import otp_service, verify_otp_hash
from app.storage.sqlite_storage import sqlite_storage


def test_otp_is_persisted_hashed_and_single_use():
    user_id = f"otp-test-{uuid.uuid4().hex}"
    try:
        otp = otp_service.create_otp(user_id, "email_verification")

        with sqlite3.connect(sqlite_storage.db_path) as conn:
            row = conn.execute(
                "SELECT otp_hash, used FROM auth_otps WHERE user_id = ? AND purpose = ?",
                (user_id, "email_verification"),
            ).fetchone()

        assert row is not None
        assert row[0] != otp
        assert verify_otp_hash(otp, row[0])
        assert row[1] == 0
        assert otp_service.get_remaining_cooldown(user_id, "email_verification") > 0

        assert otp_service.verify_otp(user_id, "email_verification", otp)["success"]
        replay = otp_service.verify_otp(user_id, "email_verification", otp)
        assert not replay["success"]
        assert "already been used" in replay["error"]
    finally:
        otp_service.invalidate_all(user_id)


def test_totp_replay_and_recovery_codes_are_one_time():
    user_id = f"totp-test-{uuid.uuid4().hex}"
    replay_hash = uuid.uuid4().hex

    assert sqlite_storage.consume_totp_code(user_id, replay_hash)
    assert not sqlite_storage.consume_totp_code(user_id, replay_hash)

    recovery_codes = sqlite_storage.create_totp_recovery_codes(user_id)
    try:
        assert len(recovery_codes) == 10
        with sqlite3.connect(sqlite_storage.db_path) as conn:
            rows = conn.execute(
                "SELECT code_hash, used_at FROM totp_recovery_codes WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        stored_hashes = {row[0] for row in rows}
        assert len(stored_hashes) == 10
        assert not stored_hashes.intersection(recovery_codes)

        code = recovery_codes[0]
        assert sqlite_storage.consume_totp_recovery_code(user_id, code)
        assert not sqlite_storage.consume_totp_recovery_code(user_id, code)
    finally:
        with sqlite3.connect(sqlite_storage.db_path) as conn:
            conn.execute("DELETE FROM totp_recovery_codes WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM used_totp_codes WHERE user_id = ?", (user_id,))
