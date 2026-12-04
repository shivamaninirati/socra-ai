# SOCRA AI Windows launcher preparation

These scripts are development and release-candidate launchers. They do not
install Python, Node.js, Ollama, or Windows Event Log permissions, and they do
not replace a signed installer.

## Start

From PowerShell:

```powershell
.\installer\Start-SOCRA.ps1
```

The launcher starts the backend and frontend as separate processes, checks for
Ollama, and confirms whether `llama3:latest` is installed. Ollama remains a
separate installation and is never replaced by SOCRA AI.

## Stop

```powershell
.\installer\Stop-SOCRA.ps1
```

The stop script only stops processes recorded by the launcher. It does not
delete the database, configuration, logs, backups, or collected telemetry.

## Release installer requirements

Before packaging these scripts into a user-facing installer, add a signed
installer, dependency checks, Windows Event Log permission guidance, clean
shutdown handling for the collector, upgrade preservation, rollback, and a
user-approved update flow. Do not package `.env`, `backend/data`, runtime logs,
or local databases.
