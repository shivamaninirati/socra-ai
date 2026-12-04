from app.ai.cybersecurity_engine import CybersecurityEngine


def test_brute_force_event_returns_required_analysis_contract():
    event = {
        "event": {
            "host": "WKSTN-01",
            "event_id": 4625,
            "time": "2026-12-03T10:00:00Z",
            "user": "administrator",
            "source_ip": "192.0.2.10",
        },
        "detection": {
            "detection": "Failed Login",
            "severity": "High",
            "description": "Repeated failed authentication attempts",
        },
        "ioc": {"ips": ["192.0.2.10"], "hashes": []},
    }

    result = CybersecurityEngine.analyze_event(event)

    assert result["success"] is True
    assert result["severity"] == "High"
    assert result["confidence"]["level"] in {"High", "Medium", "Low"}
    assert "192.0.2.10" in " ".join(result["evidence_observed"])
    assert any(item["id"] == "T1110" for item in result["mitre_attack"])
    assert result["recommended_investigation_steps"]
    assert result["recommended_response_actions"]


def test_simple_4688_answer_never_calls_external_provider():
    result = CybersecurityEngine.simple_answer("Explain Windows Event ID 4688")

    assert result is not None
    assert result["severity"] == "Informational"
    assert "process creation" in result["summary"].lower()
    assert not result["mitre_attack"]


def test_empty_event_returns_safe_structured_result():
    result = CybersecurityEngine.analyze_event({})

    assert result["success"] is True
    assert result["severity"] == "Informational"
    assert "No structured evidence" in " ".join(result["evidence_observed"])


def test_single_failed_logon_is_not_overstated_as_brute_force():
    result = CybersecurityEngine.analyze_event(
        {
            "event": {"event_id": 4625, "host": "WORKSTATION-2"},
            "detection": {"detection": "Failed Login", "severity": "Low"},
        }
    )

    assert result["mitre_attack"] == []


def test_security_log_clear_uses_specific_mitre_subtechnique():
    result = CybersecurityEngine.analyze_event(
        {
            "event": {"event_id": 1102, "host": "SERVER-1"},
            "detection": {"detection": "Security event log cleared", "severity": "High"},
        }
    )

    assert any(item["id"] == "T1070.001" for item in result["mitre_attack"])
