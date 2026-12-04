"""
SOCRA AI — Windows Security Event Log privilege detection.

The Security channel can only be opened by an elevated process. The existing
WindowsEventReader deliberately swallows the open failure (error 1314 /
ERROR_PRIVILEGE_NOT_HELD) and returns [] so collection continues for the
channels it *can* read. That silent behavior makes the collector look healthy
while the most security-relevant events are never read.

This module probes the channel up-front so the collector can clearly report:

    "Administrator privileges required for Security Event Log collection."

instead of pretending Security collection is working. It is a small, additive
helper — the existing collector code is preserved untouched.
"""

try:
    import win32evtlog

    HAS_WIN32 = True
except ImportError:
    win32evtlog = None
    HAS_WIN32 = False

PRIVILEGE_ERROR_MESSAGE = "Administrator privileges required for Security Event Log collection."

# ERROR_PRIVILEGE_NOT_HELD (Windows SDK winerror.h)
ERROR_PRIVILEGE_NOT_HELD = 1314


def security_log_access():
    """Probe access to the Windows Security Event Log channel."""
    if not HAS_WIN32:
        return False, "Windows event logs not available on this platform"

    try:
        handle = win32evtlog.OpenEventLog(None, "Security")
        win32evtlog.CloseEventLog(handle)
        return True, "Security Event Log accessible"
    except Exception as e:
        error_code = getattr(e, "winerror", None) or getattr(e, "args", [None])[0]
        if error_code == ERROR_PRIVILEGE_NOT_HELD:
            return False, PRIVILEGE_ERROR_MESSAGE
        return False, f"Security Event Log error: {e}"
