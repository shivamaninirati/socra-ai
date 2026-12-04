# Sigma Detection Engineering Reference

Source: Sigma rule specification and project documentation (https://github.com/SigmaHQ/sigma).

- Sigma is a generic, open signature format for describing log-based detection logic. A rule must be translated for a target log source and backend before execution.
- A Sigma rule's logsource, detection selection, condition, fields, status, and references should be reviewed before deployment.
- A match is a detection signal, not proof of malicious activity. Validate field mappings, expected administrative behavior, false positives, and supporting telemetry.
- Do not execute or deploy generated rules automatically. Test rule logic against representative data and require analyst approval before production use.
- Record the Sigma rule identifier, version, source, backend conversion, and tuning changes when presenting a detection result.
