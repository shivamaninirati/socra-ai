# MITRE ATT&CK SOC Mapping Reference

Source: MITRE ATT&CK Enterprise Matrix (https://attack.mitre.org/).

- T1110 Brute Force is a Credential Access technique. Evidence includes repeated failed authentication by account, source or lockout behavior.
- T1059 Command and Scripting Interpreter is an Execution technique. Sub-techniques include T1059.001 PowerShell and T1059.003 Windows Command Shell.
- T1059.001 PowerShell should be mapped when PowerShell script execution or process telemetry is observed.
- T1053.005 Scheduled Task is a persistence/execution technique used to create or modify scheduled tasks.
- T1070 Indicator Removal is a Defense Evasion technique, including clearing or stopping event logging.
- T1068 Exploitation for Privilege Escalation is a Privilege Escalation technique and should not be assigned without supporting evidence.
