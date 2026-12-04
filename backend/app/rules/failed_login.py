class FailedLoginRule:
    def check(self, event):

        if str(event.get("event_id", "")).strip() == "4625":
            return {
                "detection": "Failed Logon Attempt",
                "severity": "Low",
                "description": "A single authentication failure was recorded; one event alone does not establish brute force activity.",
                "recommendation": "Review the account, source host, logon type and nearby authentication events for repeated failures or password spraying.",
                "severity_rationale": "One failed logon is low confidence by itself; severity should increase only when correlated with repeated or unusual activity.",
            }

        return None
