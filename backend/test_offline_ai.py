import asyncio
from types import SimpleNamespace

import ollama

from app.ai.ai_engine import AIEngine
from app.core.config import settings
from app.routes import settings as settings_routes
from app.services import threat_intelligence_services as threat_intel
from app.services.ollama_service import OllamaService


def test_disabled_ollama_leaves_deterministic_mode_available(monkeypatch):
    monkeypatch.setattr(settings, "AI_PROVIDER", "ollama")
    monkeypatch.setattr(settings, "OLLAMA_ENABLED", False)
    monkeypatch.setattr(settings, "LOCAL_ONLY_MODE", True)

    engine = AIEngine()

    health = engine.health()
    assert health["available"] is False
    assert health["mode"] == "offline_deterministic"
    assert "disabled" in health["detail"].lower()
    assert "disabled" in engine.chat_with_history([]).lower()
    assert "SOCRA AI Unavailable" in asyncio.run(_collect_stream(engine))[0]


def test_offline_investigation_returns_evidence_based_structured_result(monkeypatch):
    monkeypatch.setattr(settings, "OLLAMA_ENABLED", False)
    monkeypatch.setattr(settings, "LOCAL_ONLY_MODE", True)

    result = AIEngine().investigate(
        {
            "event": {
                "event_id": 4625,
                "host": "WKSTN-01",
                "time": "2026-03-01T10:00:00Z",
                "user": "analyst",
            },
            "detection": {"detection": "Failed Login", "severity": "Low"},
        }
    )

    assert result["success"] is True
    assert result["available"] is False
    assert result["mode"] == "offline_deterministic"
    assert "Deterministic local rules" in result["provider"]
    assert "WKSTN-01" in result["analysis"]
    assert "Evidence observed" in result["analysis"]


async def _collect_stream(engine):
    return [chunk async for chunk in engine.chat_with_history_stream([])]


def test_local_only_blocks_unregistered_external_providers(monkeypatch):
    monkeypatch.setattr(settings, "AI_PROVIDER", "openai")
    monkeypatch.setattr(settings, "OLLAMA_ENABLED", True)
    monkeypatch.setattr(settings, "LOCAL_ONLY_MODE", True)

    health = AIEngine().health()

    assert health["available"] is False
    assert health["mode"] == "offline_deterministic"
    assert "local-only" in health["detail"].lower()


def test_remote_ollama_is_blocked_by_local_only(monkeypatch):
    monkeypatch.setattr(settings, "AI_PROVIDER", "ollama")
    monkeypatch.setattr(settings, "OLLAMA_ENABLED", True)
    monkeypatch.setattr(settings, "LOCAL_ONLY_MODE", True)
    monkeypatch.setattr(settings, "OLLAMA_HOST", "https://ollama.example")
    monkeypatch.setattr(settings, "ALLOW_REMOTE_OLLAMA", False)
    monkeypatch.setattr(
        "app.ai.ai_engine.create_provider",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("provider must not be created")
        ),
    )

    health = AIEngine().health()

    assert health["available"] is False
    assert "blocked" in health["detail"].lower()


def test_admin_ai_settings_are_applied_and_audited(monkeypatch):
    monkeypatch.setattr(settings, "OLLAMA_ENABLED", True)
    monkeypatch.setattr(settings, "LOCAL_ONLY_MODE", True)
    monkeypatch.setattr(settings_routes, "record_audit", lambda *args, **kwargs: None)
    body = settings_routes.AISettingsRequest(
        ollama_enabled=False,
        local_only_mode=True,
        model="llama3:latest",
    )

    result = settings_routes.update_ai_settings(body, admin={"sub": "admin"})

    assert settings.OLLAMA_ENABLED is False
    assert result["available"] is False
    assert result["mode"] == "offline_deterministic"


def test_provider_health_is_cached_and_can_be_forced(monkeypatch):
    class FakeProvider:
        model = "test-model"

        def __init__(self):
            self.probes = 0

        def health(self):
            self.probes += 1
            return {
                "success": True,
                "available": True,
                "model": self.model,
                "model_installed": True,
                "models": [self.model],
            }

    provider = FakeProvider()
    monkeypatch.setattr(settings, "AI_PROVIDER", "ollama")
    monkeypatch.setattr(settings, "OLLAMA_ENABLED", True)
    monkeypatch.setattr(settings, "LOCAL_ONLY_MODE", False)
    monkeypatch.setattr(settings, "OLLAMA_MODEL", provider.model)
    monkeypatch.setattr("app.ai.ai_engine.create_provider", lambda *_a, **_kw: provider)
    AIEngine._health_cache.clear()

    engine = AIEngine()
    assert engine.health()["available"] is True
    assert engine.health()["available"] is True
    assert provider.probes == 1

    engine.health(force=True)
    assert provider.probes == 2


def test_ollama_stream_closes_async_client_on_consumer_cancellation(monkeypatch):
    class FakeAsyncClient:
        closed = False

        def __init__(self, **_kwargs):
            pass

        async def chat(self, **_kwargs):
            async def chunks():
                yield SimpleNamespace(message=SimpleNamespace(content="first"))
                await asyncio.Event().wait()

            return chunks()

        async def close(self):
            self.closed = True

    client = FakeAsyncClient()
    monkeypatch.setattr(ollama, "AsyncClient", lambda **kwargs: client)

    async def consume_then_cancel():
        stream = OllamaService().chat_with_history_stream([])
        first_chunk = await anext(stream)
        await stream.aclose()
        return first_chunk

    assert asyncio.run(consume_then_cancel()) == "first"
    assert client.closed is True


def test_threat_intelligence_respects_local_only_mode(monkeypatch):
    monkeypatch.setattr(settings, "LOCAL_ONLY_MODE", True)
    monkeypatch.setattr(settings, "VT_API_KEY", "configured-test-key")
    monkeypatch.setattr(settings, "ABUSEIPDB_API_KEY", "configured-test-key")
    monkeypatch.setattr(
        threat_intel,
        "_internal_intelligence",
        lambda *_args: {"searched": True, "events": [], "total_sightings": 0},
    )

    result = threat_intel.ThreatIntelligenceService().lookup("198.51.100.10")

    assert result["providers"]["virustotal"]["status"] == "disabled_local_only"
    assert result["providers"]["abuseipdb"]["status"] == "disabled_local_only"
