<div align="center">

# 🛰️ SOCRA AI

### AI-Powered SOC Investigation Platform

<p>
  <img src="https://img.shields.io/badge/platform-Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="platform"/>
  <img src="https://img.shields.io/badge/backend-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="backend"/>
  <img src="https://img.shields.io/badge/frontend-React%2019-61DAFB?style=for-the-badge&logo=react&logoColor=black" alt="frontend"/>
  <img src="https://img.shields.io/badge/AI-Ollama%20%2F%20Llama%203-black?style=for-the-badge&logo=meta&logoColor=white" alt="ai"/>
  <img src="https://img.shields.io/badge/database-SQLite%20WAL-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="database"/>
</p>

<p>
  <img src="https://github.com/shivamaninirati/socra-ai/actions/workflows/ci.yml/badge.svg" alt="SOCRA AI CI"/>
</p>

<p>
  <b>🚀 Version:</b> v0.1.0 development snapshot &nbsp; | &nbsp;
  <b>🟡 Status:</b> Not release-certified &nbsp; | &nbsp;
  <b>🛡️ Platform:</b> Windows
</p>

**Self-hosted. Real-time. MITRE ATT&CK aware.**  
Collect Windows telemetry, detect threats, investigate alerts, and let AI do the first pass.

</div>

<br/>

## 📑 Table of Contents

- [🚀 What It Does](#-what-it-does)
- [🏗️ Architecture](#️-architecture)
- [📋 Requirements](#-requirements)
- [⚙️ Installation](#️-installation)
- [🗄️ Database](#️-database)
- [🖥️ Windows Telemetry](#️-windows-telemetry)
- [🤖 AI Chat / Ollama Setup](#-ai-chat--ollama-setup)
- [🔌 Splunk (Optional)](#-splunk-optional)
- [▶️ Running the Application](#️-running-the-application)
- [🛠️ Development Usage](#️-development-usage)
- [⚠️ Known Limitations](#️-known-limitations)
- [📄 License](#-license)

---

## 🚀 What It Does

| | |
|---|---|
| 📡 **Collects** | Windows Event Logs in real time (Security, System, Application, and optional Sysmon) |
| 🔎 **Detects** | Suspicious activity using 100+ event rules and process intelligence |
| 🗂️ **Classifies** | Events by severity, mapped to MITRE ATT&CK techniques |
| 🕵️ **Investigates** | Alerts via an enterprise workspace — related events, process tree, IOCs, analyst notes |
| 🧠 **Analyzes** | Deterministic local SOC answers by default, with optional Ollama chat and investigation assistance |
| 💬 **Chats** | SOCRA Local AI or Ollama modes, streaming replies, saved recent conversations, and response-time display |
| 📊 **Reports** | Filterable, exportable SOC activity reports |
| 📈 **Visualizes** | Threat trends on a live dashboard with real-time WebSocket updates |

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    Frontend (React 19)                    │
│  Dashboard │ Alerts │ Investigation │ Timeline │ Reports  │
│  AI Chat │ Threat Hunting │ Settings │ Enterprise Search  │
└──────────────────────┬──────────────────────────────────┘
                       │ REST API + WebSocket (JWT auth)
┌──────────────────────┴──────────────────────────────────┐
│                   Backend (FastAPI)                       │
│  Auth │ Analytics │ AI │ Cases │ Search │ Settings        │
│  Detection │ Severity │ MITRE │ IOC │ Event Processor     │
└──────────────────────┬──────────────────────────────────┘
                       │
┌──────────────────────┴──────────────────────────────────┐
│              SQLite (WAL mode, single-writer)             │
│  events │ investigations │ cases │ collector_state        │
└──────────────────────┬──────────────────────────────────┘
                       │
┌──────────────────────┴──────────────────────────────────┐
│         Windows Event Log Collector (Python)              │
│  Security │ System │ Application │ Sysmon (optional)     │
└─────────────────────────────────────────────────────────┘
```

---

## 📋 Requirements

<table>
<tr><th>🐍 Backend</th><th>🌐 Frontend</th></tr>
<tr valign="top">
<td>

- Python 3.10+
- Windows OS *(for Windows Event Log collection)*
- SQLite *(bundled with Python)*
- Ollama *(optional — AI features)*

</td>
<td>

- Node.js 18+
- npm or compatible package manager

</td>
</tr>
</table>

---

## ⚙️ Installation

<details open>
<summary><b>1️⃣ Clone the Repository</b></summary>

```bash
git clone https://github.com/shivamaninirati/socra-ai.git
cd socra-ai
```
</details>

<details open>
<summary><b>2️⃣ Backend Setup</b></summary>

```bash
cd backend

# Create virtual environment
python -m venv venv
venv\Scripts\activate   # Windows
# source venv/bin/activate  # Linux/Mac

# Install dependencies
pip install -r requirements.txt
```
</details>

<details open>
<summary><b>3️⃣ Frontend Setup</b></summary>

```bash
cd frontend

# Install dependencies
npm install
```
</details>

---

## 🗄️ Database

SOCRA AI uses **SQLite with WAL** (Write-Ahead Logging) for concurrent read/write access. The database is created automatically at `backend/data/socra.db` on first run.

| Table | Purpose |
|---|---|
| `events` | All collected Windows security events with denormalized columns |
| `investigations` | Persistent investigation records |
| `cases` | Case management records |
| `collector_state` | Collector resumability state |

> Migrations run automatically on startup — no manual step required.

---

## 🖥️ Windows Telemetry

The collector always reads Security, System, and Application. Additional channels are opt-in through `WINDOWS_EXTRA_CHANNELS` in `backend/.env`; supported channel names and example values are listed in `backend/.env.example`. PowerShell, Task Scheduler, Defender, and RDP operational channels can substantially increase collection and database volume, so enable only the channels your SOC needs.

The native collector actively reads these Windows Event Log channels:

| Channel | Collected | Notes |
|---|---|---|
| 🔐 Security | ✅ (elevated only) | Needs Administrator; without elevation the channel is skipped and reported (`security_log_accessible: false`) — never a silent failure |
| 💻 System | ✅ | No elevation required |
| 📋 Application | ✅ | No elevation required |
| 🧬 Microsoft-Windows-Sysmon/Operational | ⚪ Optional | Collected only when Sysmon is installed; probed at startup and re-probed every ~5 minutes |

Every event keeps its source channel, provider, event ID, record number, exact
timestamp (ISO-8601) and raw message. Duplicate ingestion is prevented per
channel by a record-number watermark persisted in the `collector_state` table
(restarts do not re-ingest history); if a log's record numbering restarts
(log cleared/rotated) the watermark resets automatically instead of dropping
all future events.

### Sysmon Prerequisites (optional)

Sysmon is **not required**. When installed, its Operational channel is
detected and registered automatically as an extra source:

```powershell
# https://learn.microsoft.com/sysinternals/downloads/sysmon
sysmon64 -i sysmonconfig.xml
```

When the channel is missing, the collector records
`source_status.sysmon = {"available": false, ...}` and keeps collecting the
Windows channels — a missing source never stops the working ones. Installing
or removing Sysmon later needs no restart (the collector re-probes every
~5 minutes).

### Required Windows Permissions

| Channel | Permission |
|---|---|
| Security | Administrator — run elevated (admin shell or Task Scheduler "Run with highest privileges") |
| System / Application | Standard user |
| Sysmon/Operational | Standard user (read) |

### Collector Startup & Troubleshooting

```bash
cd backend
python main.py                     # in-process collector (development)
python install_collector.py task   # install standalone scheduled task
python run_collector.py            # run standalone manually
```

| Symptom | Cause / Fix |
|---|---|
| `Administrator privileges required for Security Event Log collection.` | Process not elevated — Security is skipped until it is; System/Application continue |
| `Sysmon optional source not available` | Sysmon not installed (normal) — auto-registered ~5 minutes after installation |
| No events at all | Check `source_status`, `last_error` and `channels` on `/live/status` or in Settings |
| `Refusing to start a duplicate collector` | Single-instance lock — only one collector runs at a time (by design) |

### Collector Modes

<table>
<tr><th>🧪 In-Process (Development)</th><th>🏭 Standalone (Production)</th></tr>
<tr valign="top">
<td>

```bash
cd backend
python main.py
```

</td>
<td>

```bash
cd backend
python install_collector.py task    # Install as scheduled task
python run_collector.py             # Or run manually
```

</td>
</tr>
</table>

> The standalone collector persists to SQLite independently. The API server detects it and forwards events to the live WebSocket pipeline without duplicating collection.

---

## 🤖 AI Chat / Ollama Setup

SOCRA's core collection, detection, search, case, investigation, and reporting
workflows do not require a language model. AI Chat offers two selectable modes:
**SOCRA Local AI** for deterministic answers, bundled local knowledge, and
bounded read-only SQLite lookups; or **Ollama** for locally generated model
responses when Ollama is enabled and available.

Chat streams the response as it arrives, stores conversations in Recent Chats,
and shows the response-path duration. The duration includes the backend's
provider/availability checks and generation; it is not a pure model-inference
benchmark. Ollama mode uses Ollama for greetings as well as security questions
when configured. If Ollama is disabled, unreachable, or missing the selected
model, SOCRA explains that the answer is a deterministic local fallback rather
than labeling it as model-generated. Conversation delete and rename actions
are available in the Recent Chats panel.

```bash
# 1. Install Ollama — download from https://ollama.ai

# 2. Pull a model
ollama pull llama3:latest

# 3. Verify
ollama list
```

> 💡 **Ollama is optional.** Windows event collection, SQLite storage, deterministic detections, alerting, investigations, cases, and local search do not require Ollama or internet access. When the model is unavailable, the UI reports offline deterministic mode; AI-generated analysis is not fabricated.

> The default model is `llama3:latest`. Set `OLLAMA_MODEL` in `backend/.env` to use another installed Ollama model.

In the AI Chat page, choose **SOCRA Local AI** or **Ollama** from the model
selector. To use Ollama, enable it in **Settings**, select an installed model,
and use **Test Ollama** to check connectivity. Chat selection does not override
the provider enablement or privacy restrictions in Settings and backend
configuration.

SOCRA Local AI can respond without Ollama: it handles supported greetings and
common SOC questions, uses bundled local cybersecurity/project references, and
can query bounded local summaries, recent alerts/events, cases, and
investigations. These chat lookups are read-only and report when evidence is
missing. They do not execute response actions or mutate SOC records. Local
answers are rule/reference-based; they are not generated by a separately
trained SOCRA language model.

SOCRA selects its AI backend through `AI_PROVIDER` (`ollama` by default). Providers use a shared health, investigation, chat, and streaming interface in `backend/app/ai/providers.py`; adding a provider adapter does not replace the Ollama adapter. OpenAI and Gemini are not registered implementations yet, so keep `AI_PROVIDER=ollama` until an adapter and its secret-backed configuration are added. Admins can inspect process-local provider latency, failure, timeout, first-token and cache counters at `GET /ai/metrics`.

### Offline operation and privacy

- `OLLAMA_ENABLED=true` keeps Ollama available as an optional local provider. Its default model is `llama3:latest`; health results are cached briefly to avoid repeatedly delaying settings/status requests.
- `OLLAMA_TIMEOUT_SECONDS` defaults to 30 seconds and is bounded to 5–60 seconds. Connectivity checks have a separate five-second timeout; streaming is cancelled when its consumer disconnects.
- `LOCAL_ONLY_MODE=true` is the default. It disables VirusTotal/AbuseIPDB requests even when their keys exist, blocks non-loopback Ollama hosts, and prevents future external AI adapters from being used.
- Remote Ollama requires both `LOCAL_ONLY_MODE=false` and the explicit `ALLOW_REMOTE_OLLAMA=true` configuration. Treat remote Ollama as an external data destination.
- Administrators can toggle Ollama/local-only mode and select an installed model in Settings. Those UI changes are process-local and revert to `.env` values after a backend restart.
- The Settings page can test local Ollama connectivity. If Ollama is stopped or its model is missing, deterministic SOC functions remain available. No telemetry is sent to an AI service by the offline path.
- AI Chat first checks deterministic answers and relevant bundled cybersecurity references for a fast, cited response without waiting for Ollama. It also has a SOCRA project-knowledge path for questions about collection, detections, investigations, cases, hunting, and reporting. If no local reference confidently matches, Ollama may handle the question when enabled; if no model is available, chat immediately explains that it cannot ground the answer rather than inventing facts. The local path never claims to inspect live SOC data.
- VirusTotal and AbuseIPDB are optional external integrations. Setting local-only mode off permits their configured API keys to be used during an explicit indicator lookup; requests include the queried indicator.
- Windows event collection needs access to the relevant local event channels. Security log access may require running the collector with Administrator privileges. Sysmon is optional; its absence is reported and does not disable Windows event collection.

The local project guide is a curated knowledge source, not a model trained on the repository and not a complete substitute for a human SOC analyst. Extend `backend/app/ai/knowledge/` as verified workflows change, and keep source/capability claims aligned with implemented routes and tests.

### SQLite storage maintenance

SOCRA AI keeps its SQLite database in `backend/data/socra.db` by default (or at `SOCRA_DB_PATH` when configured). Database maintenance is available to administrators through the API documentation at `/docs`:

- `GET /settings/database/health` reports database, WAL, queue, and writer health.
- `POST /settings/database/backup` creates an online backup and verifies it before publishing the file under the database folder's `backups` directory.
- `POST /settings/database/checkpoint` runs a WAL checkpoint. `PASSIVE` is the default; stronger modes should be used only when needed.
- `POST /settings/database/retention` archives expired events as compressed JSONL under `archive` before deleting them in batches. It requires `{"confirm": true}`. The default retention is 90 days, configured with `SQLITE_RETENTION_DAYS`; retention is never scheduled or run automatically.
- `/auth/audit-logs` is an admin-only, paginated view of append-only security and SOC action records.

Set `SQLITE_ARCHIVE_DIR`, `SQLITE_BACKUP_DIR`, and `SQLITE_MAINTENANCE_BATCH_SIZE` in `backend/.env` to adjust the locations and batch size. The configured archive and backup folders must stay inside the database folder. Keep backups and archives on storage with enough free space; backup creation itself does not modify or compact the live database.

---

## 🔌 Splunk (Optional)

Splunk is **never required** for collection, storage, detection, or the UI —
the local pipeline runs entirely against SQLite, and the collection path does
not import the Splunk SDK. When `SPLUNK_HOST`, `SPLUNK_USERNAME` and
`SPLUNK_PASSWORD` are set in `backend/.env`, admins can verify connectivity
with `GET /splunk/test`. Legacy Splunk-only endpoints answer with an explicit
"Splunk integration required" message instead of failing, and the settings
default to empty values when unconfigured.

---

## ▶️ Running the Application

<table>
<tr><th>🔧 Backend</th><th>🎨 Frontend</th></tr>
<tr valign="top">
<td>

```bash
cd backend
python main.py
```
📍 `http://127.0.0.1:8000`

</td>
<td>

```bash
cd frontend
npm run dev
```
📍 `http://localhost:5173`

</td>
</tr>
</table>

### 🔑 Default Credentials

There are **no production default passwords**. Create an administrator through
the explicit first-run bootstrap variables or configure valid password hashes
in `backend/.env`; see the account security guidance below. The example
username values (`admin` and `analyst`) are not usable accounts until valid
password hashes are configured. Never expose the backend `.env` file.

### 🪟 Windows development launchers

Optional PowerShell launchers are available for local development:

```powershell
.\installer\Start-SOCRA.ps1
.\installer\Stop-SOCRA.ps1
```

The start script launches the backend and Vite frontend and reports whether
local Ollama and `llama3:latest` are available. Ollama is not installed or
started by the launcher. The stop script stops only the processes recorded by
the launcher and preserves the database, configuration, logs, backups, and
telemetry. These are development/release-candidate scripts, not a signed
installer; see [installer/README.md](./installer/README.md).

---

## 🛠️ Development Usage

**Build frontend for production**
```bash
cd frontend
npm run build
```
Output → `frontend/dist/`

**Run backend tests**
```bash
cd backend
python -m pytest
```

Run a focused AI chat suite with `python -m pytest -q test_chat_response.py`.
Backend lint/format and frontend checks are defined in the GitHub Actions
workflow. Frontend commands: `npm run lint` and `npm run build` from
`frontend/`.

**API docs** — once the backend is running, visit `http://127.0.0.1:8000/docs` for Swagger UI.

### Account security

- Enable administrator email MFA with `ADMIN_MFA_ENABLED=true`. Database admins use their registered email; the legacy environment admin uses `ADMIN_MFA_EMAIL`. Production refuses startup unless `APP_ENV=production`, explicit HTTPS `CORS_ORIGINS`, and admin MFA are configured. Admin sign-in also requires working SMTP credentials so the verification code can be delivered.
- The administrator APIs `GET /auth/users` and `PATCH /auth/users/{user_id}/role` manage `soc_manager`, `tier1_analyst`, `tier2_analyst`, and `read_only_auditor` roles. Existing `analyst` accounts map to Tier 1. Role changes revoke that user's sessions.
- `GET /auth/sessions` lists the current user's session metadata; `GET /auth/sessions/admin` lists all sessions for admins; `DELETE /auth/sessions/{token_id}` revokes an owned session (or any session for admins).
- `GET /auth/audit-logs` provides a paginated administrator view. Audit rows are append-only at the SQLite application layer; never grant database file access to untrusted users.

### TLS deployment on a Windows collector host

The event collector reads Windows event logs, so keep the FastAPI backend native on the Windows host. The included Compose service runs Caddy for TLS and serves the built React files; it reverse proxies API and WebSocket traffic to the native backend.

1. Build the frontend with `VITE_API_URL=/api` (copy `frontend/.env.production.example` to the frontend production env file before building).
2. Configure `backend/.env` with a strong `SECRET_KEY`, `APP_ENV=production`, `ADMIN_MFA_ENABLED=true`, `CORS_ORIGINS=https://your-soc-domain`, and working SMTP credentials. Set `ADMIN_MFA_EMAIL` for the legacy environment admin if that account is used.
3. Start the backend so it listens on port 8000 and restrict that port with Windows Firewall so only the local proxy can reach it.
4. Copy `deploy/.env.example` to `deploy/.env`, set `SOCRA_DOMAIN`, then run `docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d`. Point DNS at this host and allow inbound ports 80 and 443 so Caddy can provision TLS.

This Compose file intentionally contains the proxy only; it does not containerize Windows event collection or the SQLite database. Keep the database and its backups on persistent host storage.

---

## ⚠️ Known Limitations

| Limitation | Detail |
|---|---|
| 📡 Collected channels | Security, System, Application, optional Sysmon, and optional operational channels controlled by `WINDOWS_EXTRA_CHANNELS` |
| 🪟 Windows Only | Collector requires Windows OS; the Security channel additionally requires Administrator privileges |
| 🖥️ Single Machine | Designed for single-machine deployment, not distributed |
| 🐳 Container scope | The included Compose deployment runs Caddy only; the Windows backend and SQLite storage remain on the host |
| 🗄️ SQLite | Not suited for extremely high-volume environments (millions of events/day) |
| 🤖 AI providers | Ollama is implemented and defaults to `llama3:latest`; OpenAI and Gemini adapters are not implemented yet |
| 🔕 No Email/Slack Alerts | Notifications are in-app only, no external integrations |

---

## 📄 License

See repository for license details.

<div align="center">
<br/>
<sub>Built for defenders 🛡️ · Powered by FastAPI, React & Ollama</sub>
</div>
