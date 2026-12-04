import asyncio

from app.chat.chat_service import ChatService
from app.services.threat_intelligence_services import ThreatIntelligenceService


def test_threat_lookup_cache_is_honest_and_repeatable(monkeypatch):
    service = ThreatIntelligenceService()

    monkeypatch.setattr(
        "app.services.threat_intelligence_services._active_providers",
        lambda: [],
    )

    first = service.lookup("192.0.2.10")
    second = service.lookup("192.0.2.10")

    assert first["cache"]["hit"] is False
    assert second["cache"]["hit"] is True
    assert second["indicator"] == "192.0.2.10"


def test_common_event_question_uses_fast_deterministic_answer():
    service = ChatService()

    answer = service.ask("Explain Windows Event ID 4688")

    assert "process creation event" in answer.lower()
    assert "Windows Event ID 4688" in answer


def test_common_event_stream_does_not_require_ollama():
    service = ChatService()
    chunks = asyncio.run(_collect(service.ask_stream("What is Windows Event ID 4625?")))

    assert "failed logon" in "".join(chunks).lower()


def test_greeting_is_conversational_even_with_chat_history():
    service = ChatService()

    answer = service.ask(
        "hi",
        conversation_history=[{"role": "user", "content": "Explain Event ID 4688"}],
    )

    assert answer.startswith("Hi!")
    assert "## Summary" not in answer


def test_bare_event_id_question_answers_event_4624_locally():
    service = ChatService()

    answer = service.ask("event id 4624")

    assert "successful logon" in answer.lower()
    assert "reporting workflow" not in answer.lower()


def test_local_event_answer_works_inside_existing_conversation():
    service = ChatService()

    answer = service.ask(
        "event id 4624",
        conversation_history=[{"role": "user", "content": "hi"}],
    )

    assert "successful logon" in answer.lower()


def test_ollama_mode_falls_back_to_local_response_when_unavailable(monkeypatch):
    service = ChatService()
    monkeypatch.setattr(service.ai, "_refresh_provider", lambda: None)
    monkeypatch.setattr(service.ai, "provider", None)

    answer = service.ask("event id 4624", mode="ollama")

    assert "successful logon" in answer.lower()
    assert "Ollama is unavailable" in answer


def test_ollama_mode_routes_greetings_to_configured_model(monkeypatch):
    service = ChatService()
    monkeypatch.setattr(service.ai, "_refresh_provider", lambda: None)
    monkeypatch.setattr(service.ai, "provider", object())
    monkeypatch.setattr(
        service.ai,
        "health",
        lambda: {"available": True, "model_installed": True},
    )
    captured = {}

    async def fake_stream(messages):
        captured["messages"] = messages
        yield "Hello from Ollama."

    monkeypatch.setattr(service.ai, "chat_with_history_stream", fake_stream)

    chunks = asyncio.run(_collect(service.ask_stream("hi", mode="ollama")))

    assert "".join(chunks) == "Hello from Ollama."
    assert captured["messages"][-1] == {"role": "user", "content": "hi"}


def test_local_ai_answers_soc_overview_from_sqlite(monkeypatch):
    from app.chat import chat_service

    monkeypatch.setattr(
        chat_service.sqlite_storage,
        "get_todays_analytics",
        lambda: {
            "total": 18,
            "hosts_distinct": 2,
            "severity_counts": {
                "Critical": 1,
                "High": 2,
                "Medium": 3,
                "Low": 4,
                "Informational": 8,
            },
            "top_hosts": [["WS-01", 12]],
        },
    )
    monkeypatch.setattr(
        chat_service.sqlite_storage,
        "get_alert_status_counts",
        lambda: {"New": 4, "Investigating": 2, "Contained": 0, "Resolved": 1, "Closed": 0},
    )

    answer = ChatService().ask("Summarize today's SOC status")

    assert "Persisted event records: 18" in answer
    assert "WS-01 (12)" in answer
    assert "New: 4" in answer


def test_local_ai_lists_recent_alerts_from_bounded_sqlite_query(monkeypatch):
    from app.chat import chat_service

    captured = {}

    def fake_query(filters):
        captured.update(filters)
        return {
            "total": 1,
            "results": [
                {
                    "event": {"event_id": 4625, "host": "WS-01", "time": "2026-12-04T10:00:00"},
                    "detection": {"severity": "High", "detection": "Repeated failed logons"},
                }
            ],
        }

    monkeypatch.setattr(chat_service.sqlite_storage, "query_events", fake_query)

    answer = ChatService().ask("Show recent high alerts")

    assert captured == {"limit": 5, "offset": 0, "severity": "High"}
    assert "WS-01" in answer
    assert "Repeated failed logons" in answer


def test_local_ai_lists_cases_and_investigations_with_bounded_queries(monkeypatch):
    from app.chat import chat_service

    calls = []

    def cases(limit, active_only=False):
        calls.append(("cases", limit, active_only))
        return [
            {"case_id": "case-1", "title": "Suspicious login", "status": "Open", "priority": "High"}
        ]

    def investigations(limit, active_only=False):
        calls.append(("investigations", limit, active_only))
        return [
            {
                "id": "inv-1",
                "host": "WS-01",
                "event_id": "4625",
                "severity": "High",
                "status": "Open",
            }
        ]

    monkeypatch.setattr(chat_service.sqlite_storage, "get_cases", cases)
    monkeypatch.setattr(chat_service.sqlite_storage, "get_investigations", investigations)
    service = ChatService()

    case_answer = service.ask("List recent cases")
    investigation_answer = service.ask("Show active investigations")

    assert "Suspicious login" in case_answer
    assert "inv-1" in investigation_answer
    assert calls == [("cases", 5, False), ("investigations", 5, True)]


def test_local_ai_does_not_mutate_soc_records_from_chat():
    answer = ChatService().ask("Close case CASE-123")

    assert "does not change" in answer
    assert "No action was taken" in answer


def test_local_ai_alert_lookup_can_filter_by_event_id(monkeypatch):
    from app.chat import chat_service

    captured = {}
    monkeypatch.setattr(
        chat_service.sqlite_storage,
        "query_events",
        lambda filters: captured.update(filters) or {"total": 0, "results": []},
    )

    answer = ChatService().ask("Show alerts for event id 4624")

    assert captured == {"limit": 5, "offset": 0, "event_id": "4624"}
    assert "No alert/event records" in answer


def test_project_workflow_chat_uses_local_project_knowledge(monkeypatch):
    service = ChatService()
    monkeypatch.setattr(
        service.ai,
        "health",
        lambda: (_ for _ in ()).throw(AssertionError("Ollama must not be checked")),
    )

    answer = service.ask("How does SOCRA process alerts through investigation, cases, and reports?")

    assert "SOCRA project guidance" in answer
    assert "Investigation workflow" in answer
    assert "Case-management workflow" in answer
    assert "Reporting workflow" in answer


def test_project_workflow_chat_stream_is_local_without_ollama():
    service = ChatService()
    chunks = asyncio.run(
        _collect(service.ask_stream("Explain SOCRA's offline mode and local SOC workflow."))
    )

    answer = "".join(chunks)
    assert "SOCRA project guidance" in answer
    assert "offline-first" in answer.lower()


def test_local_greeting_streams_incrementally():
    chunks = asyncio.run(_collect(ChatService().ask_stream("hello")))

    assert len(chunks) > 1
    assert "".join(chunks).startswith("Hi!")


def test_security_question_gets_immediate_cited_answer_without_provider(monkeypatch):
    service = ChatService()
    monkeypatch.setattr(
        service.ai,
        "health",
        lambda: (_ for _ in ()).throw(AssertionError("local answer must not probe provider")),
    )

    answer = service.ask("Explain MITRE technique T1059.001 PowerShell")

    assert "Quick answer (local reference)" in answer
    assert "T1059.001" in answer
    assert "Sources" in answer


def test_security_question_streams_local_answer_without_provider(monkeypatch):
    service = ChatService()
    monkeypatch.setattr(
        service.ai,
        "health",
        lambda: (_ for _ in ()).throw(AssertionError("local answer must not probe provider")),
    )

    chunks = asyncio.run(
        _collect(service.ask_stream("What containment steps are recommended for an incident?"))
    )

    answer = "".join(chunks)
    assert "Quick answer (local reference)" in answer
    assert "NIST" in answer


def test_unmatched_question_gets_immediate_offline_guidance_without_model(monkeypatch):
    service = ChatService()
    monkeypatch.setattr(service.ai, "_refresh_provider", lambda: None)
    monkeypatch.setattr(service.ai, "provider", None)
    monkeypatch.setattr(
        service.ai,
        "health",
        lambda: (_ for _ in ()).throw(AssertionError("disabled provider must not be probed")),
    )

    chunks = asyncio.run(_collect(service.ask_stream("How many moons does Jupiter have?")))

    answer = "".join(chunks)
    assert "couldn't find a sufficiently relevant answer" in answer
    assert "Windows Event IDs" in answer


async def _collect(stream):
    return [chunk async for chunk in stream]


def test_streaming_question_reaches_provider_stream(monkeypatch):
    service = ChatService()
    monkeypatch.setattr(service, "build_context", lambda max_events=5: "No live events.")
    monkeypatch.setattr(
        service.knowledge, "build_prompt_context", lambda question: "No matching references."
    )
    monkeypatch.setattr(service.ai, "_refresh_provider", lambda: None)
    monkeypatch.setattr(service.ai, "provider", object())
    monkeypatch.setattr(
        service.ai,
        "health",
        lambda: {"available": True, "model_installed": True},
    )

    async def fake_stream(messages):
        assert messages[-1] == {"role": "user", "content": "Investigate this unusual login"}
        yield "First "
        yield "token"

    monkeypatch.setattr(service.ai, "chat_with_history_stream", fake_stream)
    chunks = asyncio.run(
        _collect(service.ask_stream("Investigate this unusual login", mode="ollama"))
    )

    assert chunks == ["First ", "token"]


def test_streamed_chat_saves_both_messages_and_supplied_evidence(client, admin_token, monkeypatch):
    from app.routes import ai as ai_routes

    captured = {}

    async def fake_ask_stream(
        question, conversation_history=None, context=None, mode="socra_local"
    ):
        captured["question"] = question
        captured["context"] = context
        captured["mode"] = mode
        yield "Analysis line one\n"
        yield "Analysis line two"

    monkeypatch.setattr(ai_routes.chat, "ask_stream", fake_ask_stream)
    headers = {"Authorization": f"Bearer {admin_token}"}
    created = client.post(
        "/ai/conversations/new",
        json={"title": "New Conversation"},
        headers=headers,
    )
    assert created.status_code == 200
    conversation_id = created.json()["conversation"]["id"]

    context = {"event": {"event_id": 4625, "host": "WORKSTATION-1"}}
    response = client.post(
        "/ai/chat/stream",
        json={
            "question": "Analyze this event",
            "conversation_id": conversation_id,
            "context": context,
            "mode": "ollama",
        },
        headers=headers,
    )

    assert response.status_code == 200
    assert captured == {"question": "Analyze this event", "context": context, "mode": "ollama"}
    assert "event: metrics" in response.text
    saved = client.get(f"/ai/conversations/{conversation_id}", headers=headers).json()
    assert [message["role"] for message in saved["messages"]] == ["user", "assistant"]
    assert saved["messages"][1]["content"] == "Analysis line one\nAnalysis line two"
    assert saved["messages"][1]["mode"] == "ollama"
    assert isinstance(saved["messages"][1]["response_time_ms"], int)


def test_stream_failure_is_saved_as_failed_not_as_analysis(client, admin_token, monkeypatch):
    from app.routes import ai as ai_routes

    async def failing_stream(question, conversation_history=None, context=None, mode="socra_local"):
        if False:
            yield ""
        raise RuntimeError("provider unavailable")

    monkeypatch.setattr(ai_routes.chat, "ask_stream", failing_stream)
    headers = {"Authorization": f"Bearer {admin_token}"}
    conversation = client.post(
        "/ai/conversations/new",
        json={"title": "New Conversation"},
        headers=headers,
    ).json()["conversation"]

    response = client.post(
        "/ai/chat/stream",
        json={"question": "Investigate an alert", "conversation_id": conversation["id"]},
        headers=headers,
    )

    assert "SOCRA AI Unavailable" in response.text
    saved = client.get(f"/ai/conversations/{conversation['id']}", headers=headers).json()[
        "messages"
    ]
    assert saved[-1]["role"] == "assistant"
    assert saved[-1]["status"] == "failed"


def test_conversation_messages_returns_most_recent_history(client, admin_token):
    from app.storage.sqlite_storage import sqlite_storage

    user_id = "history-limit-test"
    conversation = sqlite_storage.create_conversation(user_id, title="History")
    assert conversation is not None
    assert sqlite_storage.flush(timeout=3.0)
    for index in range(5):
        sqlite_storage.add_message(conversation["id"], "user", f"message-{index}")
    assert sqlite_storage.flush(timeout=3.0)

    recent = sqlite_storage.get_conversation_messages(conversation["id"], user_id=user_id, limit=2)

    assert [message["content"] for message in recent] == ["message-3", "message-4"]
