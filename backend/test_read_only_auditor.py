from datetime import UTC, datetime, timedelta

import pytest
from jose import jwt

from app.core.config import settings


@pytest.fixture
def auditor_headers():
    token = jwt.encode(
        {
            "sub": "read-only-auditor-test",
            "role": "read_only_auditor",
            "exp": datetime.now(UTC) + timedelta(minutes=5),
            "jti": "read-only-auditor-test-token",
        },
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("post", "/cases/create", {"event": {"event": {"event_id": "4624"}}}),
        ("post", "/investigations", {"event": {"event": {"event_id": "4624"}}}),
        ("post", "/ai/chat", {"question": "test action", "context": {}}),
        ("patch", "/notifications/acknowledge", {"notification_id": 1}),
        ("post", "/search/history", {"query": "event_id:4624"}),
    ],
)
def test_read_only_auditor_cannot_write(client, auditor_headers, method, path, payload):
    response = getattr(client, method)(path, headers=auditor_headers, json=payload)

    assert response.status_code == 403
