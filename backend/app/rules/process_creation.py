class ProcessCreationRule:
    PROCESS_NAMES = [
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "wmic.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "schtasks.exe",
    ]

    def check(self, event):

        event_id = str(event.get("event_id", ""))

        # Security Log Process Creation

        if event_id == "4688":
            return {
                "detection": "Process Creation",
                "severity": "Medium",
                "mitre": "T1059",
                "description": "A new Windows process was created; this event alone does not establish malicious activity.",
                "severity_rationale": "Process creation is common baseline activity and is medium severity pending contextual analysis.",
                "tuning_notes": "Correlate process name and command line with parent process, user, host and related events.",
            }

        return None
