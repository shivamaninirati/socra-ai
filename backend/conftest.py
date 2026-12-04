"""Pytest configuration and shared fixtures for SOCRA AI backend tests."""

import atexit
import os
import shutil
import sys
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from jose import jwt

# Keep integration tests away from the user's configured/default database and
# suppress real Windows Event Log collection for the entire test process.
_test_data_dir = Path(tempfile.gettempdir()) / f"socra-pytest-{uuid.uuid4().hex}"
_test_data_dir.mkdir(parents=True, exist_ok=False)
os.environ["SOCRA_DB_PATH"] = str(_test_data_dir / "socra-test.db")
os.environ["APP_ENV"] = "test"

# Add backend to path so we can import from main
sys.path.insert(0, str(Path(__file__).parent))
from app.core.config import settings
from main import app


def _cleanup_test_database():
    from app.storage.sqlite_storage import sqlite_storage

    if sqlite_storage.writer_thread and sqlite_storage.writer_thread.is_alive():
        sqlite_storage.stop_writer(timeout=30.0)
    shutil.rmtree(_test_data_dir, ignore_errors=False)


atexit.register(_cleanup_test_database)


@pytest.fixture(scope="function")
def client():
    """FastAPI TestClient for API endpoint testing."""
    with TestClient(app) as test_client:
        yield test_client


def _make_token(role: str, exp_minutes: int = 5) -> str:
    """Create a JWT token with the proper claims for verify_token to accept."""
    payload = {
        "sub": role,
        "role": role,
        "exp": datetime.now(UTC) + timedelta(minutes=exp_minutes),
        "jti": "test-token-" + role,
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


@pytest.fixture
def admin_token():
    """Valid admin JWT token for testing."""
    return _make_token("admin")


@pytest.fixture
def analyst_token():
    """Valid analyst JWT token for testing."""
    return _make_token("analyst")


@pytest.fixture
def analyst_tok():
    """Valid analyst JWT token for testing (alias for test compatibility)."""
    return _make_token("analyst")
