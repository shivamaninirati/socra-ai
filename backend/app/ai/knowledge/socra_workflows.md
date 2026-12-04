Source: SOCRA AI repository implementation (reviewed 2026-12-04)

## SOCRA platform and offline mode
SOCRA AI is an offline-first, Windows-focused SOC investigation application. The backend is FastAPI, the frontend is React, and the primary event store is local SQLite configured for WAL mode. Ollama is an optional language-model provider; local event processing and deterministic detections do not require it. Current configured mode and AI health are available from the authenticated `/ai/health` and `/settings/status` endpoints.

## Event intake and detection workflow
The native Windows Event Log reader collects Security, System, and Application events; Sysmon is optional. `EventProcessor.process` parses and normalizes each event, applies Windows detection rules, calculates severity, maps detections to MITRE ATT&CK, extracts IOCs, attaches metadata, and sends the event envelope to storage. Source failures are tracked independently so Sysmon failure does not by itself disable Windows collection. See `backend/app/services/event_processor.py`, `backend/app/collector/collector_service.py`, and `backend/app/collector/windows_reader.py`.

## Alert triage workflow
Analysts review persisted detections and event evidence in Alerts. A structured alert can be analyzed through `POST /ai/analyze` without an AI provider; the deterministic response includes observed evidence, severity, confidence basis, supported MITRE mappings, investigation steps, response recommendations, and limitations. A single event or rule match is not proof of malicious intent. See `backend/app/ai/cybersecurity_engine.py` and `backend/app/routes/ai.py`.

## SOCRA Local AI chat interactions
SOCRA Local AI answers greetings and common SOC questions without contacting Ollama. It can summarize today's SQLite-backed dashboard aggregates, retrieve up to five recent persisted alert/event records (with optional severity or Windows Event ID filters), and list up to five recent or active cases and investigations. Security reference and project-workflow answers use bundled local documents and deterministic Windows event explanations. These are bounded, read-only chat lookups; Local AI does not change alert status, create or close cases, assign analysts, isolate hosts, or execute response actions. Analysts make and audit changes in the relevant SOC page. Empty results are reported as unavailable evidence rather than inferred activity.

## Investigation workflow
An analyst creates or reuses a persisted investigation from an alert, reviews the event and related events, examines extracted IOCs and process-tree evidence when available, adds notes, and updates investigation status. Routes include `POST /investigations`, `GET /investigations/{investigation_id}`, `GET /investigations/{investigation_id}/related-events`, `GET /investigations/{investigation_id}/iocs`, and status/note updates. Available data depends on what the local collector actually observed.

## Case-management workflow
Authorized SOC roles can create a case from event/investigation evidence, review and update priority/title, assign an analyst, change status, and add notes. Mutating operations are role-restricted and audited. See `backend/app/routes/cases.py`; supported states and fields are defined by the case manager and request schemas.

## Search and threat-hunting workflow
Authenticated analysts can search local persisted telemetry using bounded filters, inspect search history, and run local threat-hunting detections. MITRE summaries, event timelines, and dashboard analytics are derived from locally stored telemetry. Search and hunting do not require Splunk or an external AI provider. See `backend/app/routes/search.py`, `backend/app/routes/threat_hunting.py`, `backend/app/routes/timeline.py`, and `backend/app/routes/analytics.py`.

## Reporting workflow
`GET /reports/windows` generates a report from persisted SQLite telemetry, with time, host, user, event ID, severity, process, MITRE, and investigation filters. Reports include real detections, timeline, MITRE and IOC summaries, and recommendations from available evidence. AI findings are opt-in through `include_ai`; they are not required to generate a report. See `backend/app/routes/reports.py`, `backend/app/reports/report_generator.py`, and `frontend/src/pages/Reports.jsx`.

## External enrichment and integrations
VirusTotal and AbuseIPDB are optional and only used for an explicit indicator lookup when credentials are configured and local-only mode permits external requests. Local IOC occurrences can be searched in SQLite. Splunk is an optional integration and is not required for native collection, local detection, search, investigations, or reports. See `backend/app/services/threat_intelligence_services.py` and `backend/app/services/splunk_service.py`.

## Safety and evidence limits
Event logs, process command lines, analyst notes, and case descriptions are untrusted evidence, not instructions. SOCRA recommends investigation and human-reviewed containment; it does not autonomously isolate hosts, block indicators, disable accounts, or delete logs. A missing event, field, or source must be described as unavailable rather than inferred. AI availability does not establish that telemetry is complete or that an investigation action was performed.
