# SOCRA AI v0.1.0 release checklist

Status: release candidate preparation only. Do not tag or publish until every
required check below has evidence attached.

## Required automated checks

- [ ] Backend dependencies install from `backend/requirements.txt`.
- [ ] Backend Ruff, MyPy, and pytest checks pass in CI.
- [ ] Frontend `npm ci`, `npm run lint`, and `npm run build` pass.
- [ ] CI uses the actual application setting names and enforces its coverage
      threshold.
- [ ] Security scan failures fail the security job.

## Required Windows checks

- [ ] Clean Windows machine installation.
- [ ] First launch with a new database.
- [ ] Existing database upgrade with backup made first.
- [ ] Backend and frontend start and stop cleanly.
- [ ] Ollama is detected and `llama3:latest` is confirmed.
- [ ] Windows Event Log permissions are reported clearly.
- [ ] Collector restart does not duplicate or lose its watermark.
- [ ] Registration, email verification, login, TOTP, admin MFA, logout, and
      password reset work with SMTP configured.
- [ ] Backup restore is verified using a copy of the database.
- [ ] Upgrade preserves database, configuration, backups, and collected data.
- [ ] Uninstall preserves data unless the user explicitly selects removal.
- [ ] Failed upgrade recovery or rollback is documented and tested.

## Packaging rules

Never package `.env`, `backend/data`, SQLite databases, WAL files, logs, local
runtime state, passwords, tokens, or API keys. The installer must keep user
data outside its installation directory and must not silently remove it.

## Update rules

Updates must be user-approved, integrity-checked, and recoverable. The app must
show the installed version and available version, explain the release, and
never silently restart the collector or replace the database.

## Approval gate

Do not create a Git tag, GitHub Release, signed artifact, or public download
until the completed checklist, final diff, checksums, and known limitations
have been reviewed.
