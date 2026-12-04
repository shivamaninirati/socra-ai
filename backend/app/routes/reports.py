import threading
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query

from app.ai.ai_engine import AIEngine
from app.auth.dependencies import get_current_user
from app.reports.report_generator import ReportGenerator
from app.services.audit_service import record_audit
from app.storage.sqlite_storage import sqlite_storage

# AI analysis is best-effort: if Ollama is slow or down, the report must
# still return instantly. Anything beyond this budget is treated as
# "AI findings unavailable" rather than making the report hang.
AI_TIMEOUT_SECONDS = 10

router = APIRouter(prefix="/reports", tags=["Reports"], dependencies=[Depends(get_current_user)])

report = ReportGenerator()
ai = AIEngine()


def _default_time_from():
    """Default report window: the last 24 hours of persisted telemetry."""
    return (datetime.utcnow() - timedelta(hours=24)).isoformat()


@router.get("/windows")
def get_windows_report(
    limit: int = Query(500, ge=1, le=100000),
    host: str | None = Query(None, description="Restrict report to a host"),
    user: str | None = Query(None, description="Restrict report to a user"),
    event_id: str | None = Query(None, description="Restrict report to an event id"),
    severity: str | None = Query(None, description="Restrict report to a severity"),
    process_name: str | None = Query(None, description="Restrict report to a process"),
    mitre: str | None = Query(None, description="Restrict report to a MITRE technique id"),
    time_from: str | None = Query(None, description="ISO start of the report window"),
    time_to: str | None = Query(None, description="ISO end of the report window"),
    investigation_id: str | None = Query(None, description="Attach real investigation findings"),
    include_ai: bool = Query(False, description="Attempt AI analysis when Ollama is available"),
    current_user: dict = Depends(get_current_user),
):
    """Generate a SOC report from REAL persisted SQLite telemetry.

    No Splunk dependency: the report is compiled from the same persistent
    event envelopes the Alerts / Timeline / Investigation modules read.
    """
    filters = {
        "time_from": time_from or _default_time_from(),
        "time_to": time_to,
        "host": host,
        "user": user,
        "event_id": event_id,
        "severity": severity,
        "process_name": process_name,
        "mitre": mitre,
        "limit": limit,
        "offset": 0,
    }
    # Drop empty filters so query_events ignores them.
    filters = {k: v for k, v in filters.items() if v not in (None, "")}

    data = sqlite_storage.query_events(filters)
    events = data.get("results", [])

    investigation = None
    if investigation_id:
        investigation = sqlite_storage.get_investigation(investigation_id)

    ai_findings = None
    if include_ai and events:
        # Run optional model/local analysis on a daemon thread with a hard
        # budget so a slow provider cannot stall report generation.
        result_box = {}

        def _run_ai():
            try:
                result_box["result"] = ai.investigate(events[0], investigation=investigation)
            except Exception:
                result_box["result"] = None

        thread = threading.Thread(target=_run_ai, daemon=True)
        thread.start()
        thread.join(timeout=AI_TIMEOUT_SECONDS)
        result = result_box.get("result")
        if result:
            analysis = result.get("analysis")
            text = (
                analysis.get("analysis")
                if isinstance(analysis, dict)
                else analysis
                if isinstance(analysis, str)
                else None
            )
            # Ollama returns an error banner (not an exception) when it is
            # unavailable — treat that as "no AI findings", never as data.
            if (
                result.get("success")
                and text
                and "# SOCRA AI Unavailable" not in text
                and "Unable to contact Ollama" not in text
                and "# SOCRA AI Error" not in text
            ):
                ai_findings = {
                    "provider": result.get("provider") or "AI provider",
                    "model": result.get("model"),
                    "mode": result.get("mode")
                    or (
                        "offline_deterministic" if result.get("available") is False else "provider"
                    ),
                    "analysis": text,
                }

    generated = report.generate(
        events,
        investigation=investigation,
        ai_findings=ai_findings,
        options={
            "scope": (
                f"persisted telemetry | {len(events)} events"
                f"{' | investigation ' + investigation_id if investigation_id else ''}"
            )
        },
    )
    record_audit(
        "report.generated",
        current_user.get("sub"),
        "report",
        "windows",
        {"event_count": len(events), "include_ai": include_ai},
    )
    return generated
