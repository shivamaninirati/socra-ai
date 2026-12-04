"""Deterministic cybersecurity analysis helpers for fast SOC responses."""

import hashlib
import re
import threading
import time
from typing import Any


class CybersecurityEngine:
    """Fast, evidence-based alert and question analysis without requiring an LLM."""

    _cache_lock = threading.Lock()
    _cache: dict[str, tuple[float, dict[str, Any]]] = {}
    CACHE_TTL_SECONDS = 300

    MITRE_HINTS = (
        (
            re.compile(
                r"\b(?:powershell|cmd\.exe|wscript|cscript|command and scripting interpreter)\b",
                re.I,
            ),
            {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution"},
        ),
        (
            re.compile(
                r"\b(?:brute force|repeated (?:failed )?(?:logon|login|authentication) (?:failures|attempts)|password spraying)\b",
                re.I,
            ),
            {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
        ),
        (
            re.compile(
                r"\b(?:exploitation for privilege escalation|privilege escalation exploit)\b", re.I
            ),
            {
                "id": "T1068",
                "name": "Exploitation for Privilege Escalation",
                "tactic": "Privilege Escalation",
            },
        ),
        (
            re.compile(r"\b(?:1102|event log cleared|wevtutil|clear windows event logs)\b", re.I),
            {"id": "T1070.001", "name": "Clear Windows Event Logs", "tactic": "Defense Evasion"},
        ),
        (
            re.compile(r"\b(?:scheduled task|4698|schtasks)\b", re.I),
            {"id": "T1053.005", "name": "Scheduled Task", "tactic": "Execution"},
        ),
    )

    @classmethod
    def _cache_get(cls, key: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with cls._cache_lock:
            item = cls._cache.get(key)
            if not item:
                return None
            expires, value = item
            if expires <= now:
                cls._cache.pop(key, None)
                return None
            return value

    @classmethod
    def _cache_set(cls, key: str, value: dict[str, Any]) -> None:
        with cls._cache_lock:
            cls._cache[key] = (time.monotonic() + cls.CACHE_TTL_SECONDS, value)
            if len(cls._cache) > 200:
                oldest = min(cls._cache, key=lambda k: cls._cache[k][0])
                cls._cache.pop(oldest, None)

    @classmethod
    def analyze_event(cls, event: dict[str, Any]) -> dict[str, Any]:
        """Analyze a structured event and return a stable response contract."""
        envelope = event if isinstance(event, dict) else {}
        event_data = envelope.get("event")
        detection_data = envelope.get("detection")
        ioc_data = envelope.get("ioc")
        observed: dict[str, Any] = event_data if isinstance(event_data, dict) else envelope
        detection: dict[str, Any] = detection_data if isinstance(detection_data, dict) else {}
        ioc: dict[str, Any] = ioc_data if isinstance(ioc_data, dict) else {}

        serialized = repr(sorted(envelope.items())).encode("utf-8", errors="replace")
        cache_key = hashlib.sha256(serialized).hexdigest()
        cached = cls._cache_get(cache_key)
        if cached:
            return {**cached, "cached": True}

        text_parts = [
            str(observed.get(field) or "")
            for field in (
                "host",
                "computer",
                "event_id",
                "process",
                "process_name",
                "command_line",
                "user",
                "source_ip",
                "destination_ip",
                "time",
            )
        ]
        text_parts.append(str(detection.get("detection") or ""))
        text_parts.append(str(detection.get("description") or ""))
        haystack = " | ".join(text_parts)

        severity = str(detection.get("severity") or "Informational").title()
        valid_severity = {"Critical", "High", "Medium", "Low", "Informational"}
        if severity not in valid_severity:
            severity = "Informational"

        detected_name = str(detection.get("detection") or "Suspicious security activity")
        event_id = observed.get("event_id")
        process = observed.get("process") or observed.get("process_name")
        user = observed.get("user")
        host = observed.get("host") or observed.get("computer")

        evidence: list[str] = []
        if host:
            evidence.append(f"Affected host: {host}")
        if event_id:
            evidence.append(f"Windows event ID: {event_id}")
        if process:
            evidence.append(f"Process: {process}")
        if user:
            evidence.append(f"User/account: {user}")
        if detected_name and detection:
            evidence.append(f"Detection: {detected_name}")

        ips = ioc.get("ips") or []
        hashes = ioc.get("hashes") or []
        if ips:
            evidence.append("Observed IP indicators: " + ", ".join(str(x) for x in ips))
        if hashes:
            evidence.append("Observed file hashes: " + ", ".join(str(x) for x in hashes))

        mitre = []
        for pattern, mapping in cls.MITRE_HINTS:
            if pattern.search(haystack):
                if mapping not in mitre:
                    mitre.append(mapping)

        reasoning = (
            f"The classification is based on observed fields and the detection '{detected_name}'. "
            "It is not a claim of malicious intent unless corroborating evidence exists."
        )

        observed_fields = sum(
            bool(value) for value in (host, event_id, process, user, detected_name)
        )
        confidence = "High" if observed_fields >= 4 else "Medium" if observed_fields >= 2 else "Low"

        next_steps = [
            "Review the raw event and surrounding telemetry for the affected host.",
            "Correlate the account, process, source IP, and timestamp across authentication and endpoint logs.",
            "Preserve relevant evidence before any containment or eradication action.",
        ]
        response_actions = [
            "Validate whether the activity is authorized with the system or account owner.",
            "Escalate as an incident if corroborating evidence confirms malicious activity.",
            "No system isolation, blocking, account disablement, or destructive action should occur without explicit human approval.",
        ]

        result = {
            "success": True,
            "available": True,
            "cached": False,
            "summary": f"{detected_name} was observed"
            + (f" on {host}" if host else " in the supplied telemetry")
            + ".",
            "threat_classification": detected_name,
            "severity": severity,
            "evidence_observed": evidence or ["No structured evidence fields were supplied."],
            "analysis_and_reasoning": reasoning,
            "mitre_attack": mitre,
            "confidence": {
                "level": confidence,
                "basis": "Evidence completeness and deterministic pattern matching; not a probability score.",
            },
            "recommended_investigation_steps": next_steps,
            "recommended_response_actions": response_actions,
            "source_references": [
                "Local detection and event evidence",
                "MITRE ATT&CK mappings are included only for patterns represented in this analysis",
            ],
            "limitations": [
                "Deterministic analysis is not equivalent to a complete incident investigation.",
                "External reputation, endpoint telemetry, and complete process ancestry may be unavailable.",
            ],
        }
        cls._cache_set(cache_key, result)
        return result

    @classmethod
    def simple_answer(cls, question: str) -> dict[str, Any] | None:
        """Return a deterministic answer for common explanations without an LLM call."""
        normalized = (question or "").strip().lower()
        if not normalized:
            return None

        simple = (
            (
                r"^(?:hi|hello|hey|good morning|good afternoon)[!. ]*$",
                "greeting",
                "Hello! I can help explain security events, analyze structured alerts, map evidence to MITRE ATT&CK, and suggest safe investigation steps. What would you like to look into?",
            ),
            (
                r"(?:(?:what is|explain|describe)\s+)?(?:windows\s+)?event(?:\s+id)?\s*#?\s*4688\b",
                "summary",
                "Windows Event ID 4688 is a process creation event. It records when a new process starts and may include the process, parent process, command line, account, and host. Correlate it with 4688/4689, 4672, 4698, and endpoint telemetry. No process should be classified as malicious solely because Event 4688 was generated.",
            ),
            (
                r"(?:(?:what is|explain|describe)\s+)?(?:windows\s+)?event(?:\s+id)?\s*#?\s*4625\b",
                "summary",
                "Windows Event ID 4625 records a failed logon. Repeated failures can indicate credential guessing or brute force, but should be correlated by account, source, logon type, and time. A single failure may also be a normal typo or stale credential.",
            ),
            (
                r"(?:(?:what is|explain|describe)\s+)?(?:windows\s+)?event(?:\s+id)?\s*#?\s*4624\b",
                "summary",
                "Windows Event ID 4624 records a successful logon. Review the account, logon type, source address, workstation, authentication package, and time. A successful logon is not suspicious by itself; correlate it with preceding failures, expected access patterns, MFA, and endpoint activity.",
            ),
            (
                r"(?:(?:what is|explain|describe)\s+)?(?:windows\s+)?event(?:\s+id)?\s*#?\s*4672\b",
                "summary",
                "Windows Event ID 4672 indicates special privileges were assigned to a logon. It is common for administrators and services, so it should be correlated with the account, logon session, process context, and expected privileged activity.",
            ),
            (
                r"(?:(?:what is|explain|describe)\s+)?(?:windows\s+)?event(?:\s+id)?\s*#?\s*4698\b|\bscheduled task creation\b",
                "summary",
                "Windows Event ID 4698 records scheduled task creation. Validate the task name, author, XML/action, trigger, run-as account, creation process, and whether the task is expected. Correlate execution with process and logon telemetry before assigning malicious intent.",
            ),
            (
                r"(?:(?:what is|explain|describe)\s+)?(?:windows\s+)?event(?:\s+id)?\s*#?\s*1102\b|\bevent log cleared\b",
                "summary",
                "Windows Security Event ID 1102 records that the Security audit log was cleared. This can be legitimate administration or attempted evidence removal. Correlate the actor, privilege assignment, process, host changes, and nearby event gaps. Potential MITRE mapping: T1070.001, Clear Windows Event Logs.",
            ),
            (
                r"(?:(?:what is|explain|describe)\s+)?(?:windows\s+)?event(?:\s+id)?\s*#?\s*4740\b|\baccount lockout\b",
                "summary",
                "Windows Event ID 4740 records an account lockout. Review the locked account, caller computer, failure volume, source systems, and whether a service or scheduled task is using stale credentials. Correlate nearby 4625 failures and any successful logons.",
            ),
            (
                r"\b(?:what is|explain)\b.*\bbrute.?force\b|\bbrute.?force attack\b",
                "summary",
                "A brute-force attempt repeatedly guesses credentials against one or more accounts. Look for clustered 4625 failures, source and target distribution, logon type, lockouts, MFA outcomes, and any successful 4624 afterward. MITRE ATT&CK: T1110, Brute Force. A small number of failures alone is not proof of an attack.",
            ),
            (
                r"\bmitre\b.*\bbrute force\b|\bt1110\b",
                "mitre",
                "MITRE ATT&CK technique T1110 is Brute Force, a Credential Access technique. Validate the source, account, logon type, failure count, success after failures, MFA state, and whether the behavior matches known activity.",
            ),
        )
        for pattern, kind, answer in simple:
            if re.search(pattern, normalized):
                mitre = (
                    [{"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"}]
                    if kind == "mitre"
                    else []
                )
                return {
                    "success": True,
                    "available": True,
                    "cached": False,
                    "summary": answer,
                    "threat_classification": "Informational explanation",
                    "severity": "Informational",
                    "evidence_observed": [
                        "No event telemetry was supplied; this is a general cybersecurity reference explanation."
                    ],
                    "analysis_and_reasoning": "This response is deterministic and based on well-known Windows security-event semantics.",
                    "mitre_attack": mitre,
                    "confidence": {
                        "level": "High",
                        "basis": "Stable reference explanation, not a conclusion about a live environment.",
                    },
                    "recommended_investigation_steps": [
                        "Provide a specific Event ID, alert, log record, or host context for environment-specific analysis."
                    ],
                    "recommended_response_actions": [
                        "No response action is required based only on this general explanation."
                    ],
                    "source_references": [
                        "Microsoft Windows security event documentation; local deterministic knowledge"
                    ],
                    "limitations": [
                        "This is general guidance, not evidence from the local SOC environment."
                    ],
                }
        return None
