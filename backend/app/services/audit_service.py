"""Append-only audit event helper for security relevant user actions."""

import sqlite3

from app.core.logger import get_module_logger
from app.storage.sqlite_storage import sqlite_storage

logger = get_module_logger("services.audit")


def record_audit(action, actor_id, target_type, target_id, details=None):
    """Store metadata about an action without recording secrets or free text."""
    try:
        sqlite_storage.record_audit_event(
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details or {},
        )
        return True
    except sqlite3.Error as exc:
        logger.critical(
            "Audit record could not be persisted: action=%s target_type=%s error=%s",
            action,
            target_type,
            exc,
        )
        return False
