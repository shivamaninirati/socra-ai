# Windows Security Event Reference

Source: Microsoft Learn, Audit Logon and Advanced Security Audit Policy (https://learn.microsoft.com/windows/security/threat-protection/auditing/basic-audit-logon-events).

- Event 4624 identifies a successful logon. Correlate account, source address, logon type, process and time before inferring account misuse.
- Event 4625 identifies a failed logon. Repeated failures across accounts or a source should be considered alongside success-after-failure and lockout telemetry.
- Event 4688 identifies process creation. Review process name, parent process, command line, account and signed status; do not classify a process as malicious solely by Event 4688.
- Event 4672 identifies assigned special privileges. It is common for administrative logons and services and requires account/context correlation.
- Event 4698 identifies scheduled task creation; validate task author, content, triggers and execution host.
