import json
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException

from app.core.config import settings
from app.routes import settings as settings_routes


def test_update_status_returns_verified_release_metadata(monkeypatch):
    monkeypatch.setattr(settings, "APP_ENV", "production")
    monkeypatch.setattr(settings, "UPDATE_REPOSITORY", "example/socra-ai")

    response = MagicMock()
    response.__enter__.return_value = response
    response.read.return_value = json.dumps(
        {
            "tag_name": "v0.2.0",
            "html_url": "https://github.com/example/socra-ai/releases/tag/v0.2.0",
            "published_at": "2026-01-01T00:00:00Z",
        }
    ).encode()
    urlopen = MagicMock(return_value=response)
    monkeypatch.setattr(settings_routes.request, "urlopen", urlopen)

    result = settings_routes.update_status()

    assert result["available_version"] == "0.2.0"
    assert result["update_available"]
    assert result["download_allowed"] is False
    assert "explicit user approval" in result["action_required"]
    urlopen.assert_called_once()


def test_update_status_rejects_malformed_release_metadata(monkeypatch):
    monkeypatch.setattr(settings, "APP_ENV", "production")
    monkeypatch.setattr(settings, "UPDATE_REPOSITORY", "example/socra-ai")

    response = MagicMock()
    response.__enter__.return_value = response
    response.read.return_value = b"[]"
    monkeypatch.setattr(settings_routes.request, "urlopen", MagicMock(return_value=response))

    with pytest.raises(HTTPException) as exc_info:
        settings_routes.update_status()

    assert exc_info.value.status_code == 502
