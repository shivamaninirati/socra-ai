# SOCRA AI v0.1.0 release candidate

## Current status

This is a preparation document, not a release announcement. The current
workspace is not approved for public distribution while clean-machine
installation, upgrade, rollback, and uninstall behavior remain unverified.

## Included capabilities

- Windows event collection and detection workflows
- Alerts, investigations, cases, reports, and enterprise search
- Ollama integration with `llama3:latest` as the default model
- Account email verification and separate TOTP MFA
- Role authorization, sessions, logout revocation, and audit records
- SQLite WAL storage, queued writes, migrations, backups, and retention tools
- Caddy deployment configuration and PowerShell development launchers

## Known release blockers

- Frontend ESLint and the production build pass locally; CI results must still
  be checked for the target commit.
- No signed Windows installer has been produced.
- Clean-machine installation, upgrade, rollback, and uninstall preservation
  have not been verified.
- An update service and in-app update approval flow are not yet implemented.
- SMTP is required for email verification, password reset, and administrator
  email MFA; development mode no longer stores or prints OTPs.
- OpenAI and Gemini adapters are not registered; Ollama remains the supported
  provider.

## Data and security policy

Release artifacts must exclude secrets, `.env` files, databases, logs, and
runtime state. User data must remain outside the installation directory and
must survive upgrades and normal uninstall.
