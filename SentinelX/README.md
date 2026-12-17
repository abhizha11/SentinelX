# SentinelX

**Open-source, lab-scale security monitoring and compliance assessment platform.**

SentinelX brings endpoint event collection, normalized security telemetry, rule-based alerting, analyst workflows, and evidence-backed internal control assessments into one self-hosted interface. It includes Linux and Windows collectors, a FastAPI backend, a React + TypeScript dashboard, and an optional Wazuh inventory/alert-summary integration.

> **Project status:** Educational / lab-scale implementation. It is not a certified SIEM, a compliance certification tool, or a production-ready managed security service. Review [Security](SECURITY.md), validate the deployment in your environment, and harden it before exposing it to users or networks.

## Contents

- [Highlights](#highlights)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Repository layout](#repository-layout)
- [Quick start with Docker](#quick-start-with-docker)
- [Local development](#local-development)
- [First-time setup](#first-time-setup)
- [Endpoint agents](#endpoint-agents)
- [Detection logic](#detection-logic)
- [Compliance workspace](#compliance-workspace)
- [Wazuh integration](#wazuh-integration)
- [API overview](#api-overview)
- [Testing](#testing)
- [Configuration](#configuration)
- [Security notes](#security-notes)
- [Known limitations](#known-limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

## Highlights

### Security monitoring and incident workflow

- Authenticated event ingestion with timestamp, severity, field, and parsed-JSON normalization while retaining the original event message.
- Linux and Windows endpoint collectors with persistent checkpoints and acknowledgement-aware batch progress.
- Rule-based detections for brute force, password spraying, successful login after failures, suspicious web requests, distinct-port scanning, and privileged account changes.
- Evidence-linked alerts, deduplication of repeated active detections, alert status workflow, analyst notes, and configurable rules.
- Dashboard metrics, charts, searchable event exploration, alert review, rule management, and source/agent inventory views.

### Identity and endpoint enrollment

- Initial administrator bootstrap using a setup token.
- Analyst, administrator, and read-only viewer roles for the SOC application.
- Separate endpoint enrollment token and per-agent bearer credentials; stored server-side as hashes.
- Agent heartbeat, batch upload, retry idempotency, inventory, and revocation workflows.
- Expiring bearer sessions and password hashing with scrypt.

### Compliance assessment and evidence

- Internal security-control register, ownership and asset context, assessments, review history, findings, remediation tasks, and CSV/PDF reporting.
- Evidence upload with SHA-256 hash metadata and independent review workflow.
- Framework catalog metadata for NIST CSF 2.0, CIS Controls 8.1, ISO/IEC 27001:2022, SOC 2 (AICPA Trust Services Criteria), and OWASP Top 10:2021.
- CSV control-catalog import. Requirement text is intentionally not bundled; import only material your organization is licensed and authorized to use.
- Independent-review checks prevent a user from reviewing their own evidence or approving their own assessment.
- Optional Wazuh snapshots remain pending until reviewed; a snapshot is not proof of compliance.

## Architecture

```mermaid
flowchart LR
  subgraph Endpoints
    L[Linux collector]
    W[Windows Event Log collector]
  end
  L -->|HTTPS enrollment / event batches| API
  W -->|HTTPS enrollment / event batches| API
  subgraph Platform
    API[FastAPI REST API]
    N[Validation and normalization]
    D[Rule detection and correlation]
    DB[(SQLite for local dev / PostgreSQL in Compose)]
    C[Compliance and evidence services]
    API --> N
    N --> DB
    N --> D
    D --> DB
    C --> DB
  end
  UI[React + TypeScript dashboard] <-->|REST API| API
  WZ[Optional Wazuh API] --> C
```

## Technology stack

| Layer | Technologies |
|---|---|
| Backend | Python, FastAPI, Pydantic, SQLAlchemy, Alembic |
| Database | SQLite for local development; PostgreSQL 16 in Docker Compose |
| Frontend | React, TypeScript, Vite, Recharts, Lucide |
| Endpoint collection | Python; Linux log files/journald; Windows Event Log via pywin32 |
| Deployment | Docker, Docker Compose, Nginx frontend container |
| Testing | pytest, FastAPI TestClient/httpx, frontend TypeScript/Vite build |

## Repository layout

```text
SentinelX/
├── .github/workflows/          # CI workflow
├── agents/
│   ├── linux/                  # Linux log collector and systemd unit
│   ├── windows/                # Windows Event Log collector
│   └── tests/                  # Collector parser tests
├── backend/
│   ├── app/main.py             # API, data models, detection and compliance logic
│   ├── alembic/                # Versioned database migrations
│   ├── tests/                  # API, auth, agent and compliance tests
│   ├── scripts/                # Maintenance utilities
│   ├── Dockerfile
│   └── requirements.txt
├── docs/
│   ├── ARCHITECTURE.md
│   ├── API.md
│   └── COMPLIANCE.md
├── frontend/
│   ├── src/                    # React application and styles
│   ├── Dockerfile
│   └── package.json
├── .env.example
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE
├── SECURITY.md
├── WAZUH_COMPLIANCE.md
└── docker-compose.yml
```

## Quick start with Docker

### Prerequisites

- Docker Desktop or Docker Engine with the Compose plugin.
- Git.
- A modern browser.

### 1. Clone the repository

```bash
git clone https://github.com/<YOUR_GITHUB_USERNAME>/SentinelX.git
cd SentinelX
```

### 2. Create environment configuration

```bash
cp .env.example .env
```

On Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

Edit `.env`. Replace every example secret with a unique, long random value. Do not commit `.env`.

Generate secrets with Python if needed:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Generate separate values for `POSTGRES_PASSWORD`, `AGENT_ENROLLMENT_TOKEN`, `SENTINELX_ADMIN_TOKEN`, and `SENTINELX_BOOTSTRAP_TOKEN`.

### 3. Start the stack

```bash
docker compose up --build -d
```

### 4. Open the application

- Dashboard: <http://localhost:8080>
- API documentation: <http://localhost:8000/docs>
- Health endpoint: <http://localhost:8000/api/health>

Create the initial administrator from the login screen using the same value configured as `SENTINELX_BOOTSTRAP_TOKEN`, then sign in. The Docker deployment uses PostgreSQL 16 and named volumes for PostgreSQL data and compliance evidence.

Useful commands:

```bash
docker compose logs -f api
docker compose logs -f web
docker compose ps
docker compose down
```

`docker compose down -v` also deletes named volumes and therefore removes persisted database/evidence data. Use it only when you intentionally want to destroy that data.

## Local development

### Prerequisites

- Python 3.11 or 3.12 (Python 3.14 is not supported by the currently pinned dependency set without a native build toolchain).
- Node.js 20 or newer and npm.
- Git.

### Backend — Windows PowerShell

Run from the repository root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r backend\requirements.txt
$env:DATABASE_URL = "sqlite:///./sentinelx.db"
$env:CORS_ORIGINS = "http://localhost:5173"
$env:SENTINELX_BOOTSTRAP_TOKEN = "replace-with-a-long-random-local-token"
python -m alembic -c backend\alembic.ini upgrade head
python -m uvicorn app.main:app --app-dir backend --reload
```

### Backend — Linux/macOS

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r backend/requirements.txt
export DATABASE_URL='sqlite:///./sentinelx.db'
export CORS_ORIGINS='http://localhost:5173'
export SENTINELX_BOOTSTRAP_TOKEN='replace-with-a-long-random-local-token'
python -m alembic -c backend/alembic.ini upgrade head
python -m uvicorn app.main:app --app-dir backend --reload
```

### Frontend

In a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

Open <http://localhost:5173>. The frontend API base URL defaults to `http://localhost:8000/api`; set `VITE_API_URL` at frontend build time to override it.

> **Database migration warning:** Back up any existing database before applying migrations. Do not run the initial migration against an older database created by a previous `create_all`-based version unless you have verified its schema. Use `alembic stamp head` only after confirming that every table and column matches the migration state.

## First-time setup

1. Start the backend and frontend, or use Docker Compose.
2. Open the dashboard and select **Create the initial administrator**.
3. Enter the configured bootstrap token and create the admin credentials.
4. Sign in and create separate accounts for day-to-day roles rather than sharing the administrator account.
5. Configure endpoint enrollment secrets on the server before enrolling collectors.
6. Confirm the API is reachable over HTTPS before enrolling remote endpoints.

SOC account creation is exposed through `POST /api/v1/users`; see Swagger at `/docs` for the request schema and role values. Compliance roles include `compliance_manager`, `assessor`, `reviewer`, and `auditor`.

## Endpoint agents

Agents enroll using a one-time enrollment token and receive a per-agent bearer credential. The enrollment token is read from the environment and is not written into the agent configuration. The returned agent credential is stored locally; protect the agent config and state directories. Remote enrollment and event uploads require HTTPS with a trusted certificate. Plain HTTP is accepted only for localhost development.

### Linux

The Linux collector reads available authentication/system log files and numeric rotated siblings. If `journalctl` is available and readable, it can also collect journal JSON. It tracks file identity and offsets (and a journal cursor), sends bounded batches, retries with backoff, and advances checkpoints only after server acknowledgement.

See [`agents/linux/README.md`](agents/linux/README.md) for installation, permissions, systemd deployment, and CA configuration.

### Windows

The Windows collector uses the Windows Event Log API through `pywin32` to read the Security and System channels by default. It stores independent record-ID checkpoints per channel and advances them only after the server acknowledges the batch.

See [`agents/windows/README.md`](agents/windows/README.md) for installation, channel permissions, Task Scheduler guidance, and CA configuration.

### Enrollment requirements

Configure these server-side variables before enrolling agents:

- `AGENT_ENROLLMENT_TOKEN`
- `SENTINELX_ADMIN_TOKEN`
- `SENTINELX_BOOTSTRAP_TOKEN`

The admin token protects agent inventory and revocation operations. Never put these values in source code, screenshots, issue reports, or public documentation.

## Detection logic

The application seeds configurable rule defaults at startup. Current default conditions are:

| Detection | Default condition |
|---|---|
| Brute force | 10 failures from one source IP within 5 minutes |
| Password spray | Failures involving 5 distinct usernames within 10 minutes |
| Login after failures | Successful login after at least 3 failures for the same username and IP |
| Suspicious web requests | Sensitive-path request or 8 requests within 5 minutes |
| Port scan | 10 distinct destination ports within 5 minutes |
| Privileged account change | Privileged account/group change event |

Rules can be managed through the dashboard. Repeated active detections are deduplicated by active rule and source IP; distinct usernames or windows from the same source can therefore merge until the alert is resolved. Detection quality depends on consistent event category/action vocabulary and normalized source fields. These rules are starter heuristics, not a replacement for mature SIEM correlation, threat intelligence, or analyst validation.

## Compliance workspace

The Compliance workspace tracks SentinelX-managed internal controls, control mappings, evidence, assessments, reviewer decisions, findings, remediation tasks, and reports.

### Assessment score

The displayed score is calculated as:

`(Compliant + 0.5 × Partially Compliant) / Assessed applicable controls × 100`

- Insufficient Evidence contributes zero.
- Not Assessed and Not Applicable are excluded from the denominator.
- If no applicable controls have been assessed, the score is shown as **Not available**.

This is an internal progress indicator only. It is not a certification, audit opinion, or attestation.

### Framework catalog

The catalog includes framework metadata for NIST CSF 2.0, CIS Controls 8.1, ISO/IEC 27001:2022, SOC 2 (AICPA Trust Services Criteria), and OWASP Top 10:2021. Full framework requirement text is not bundled. Import control catalogs only from sources and under licenses your organization is authorized to use. Verify framework versions, source provenance, and mapping accuracy; mappings require review before appearing in coverage reports.

### Evidence and review

Evidence uploads are limited to 3 MiB and PDF, CSV, JSON, TXT, or LOG formats. Evidence is stored under `backend/compliance-evidence` by default and is excluded from Git. Set `SENTINELX_EVIDENCE_DIR` to a protected persistent location for deployments. Preserve evidence storage with database backups. Uploaded evidence records retain a SHA-256 hash. Review is independent: a user cannot verify their own evidence or approve their own assessment.

For details, see [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) and [`WAZUH_COMPLIANCE.md`](WAZUH_COMPLIANCE.md).

## Wazuh integration

Wazuh integration is optional. Configure `WAZUH_API_URL`, `WAZUH_API_USER`, and `WAZUH_API_PASSWORD`; set `WAZUH_API_CA_BUNDLE` when using a private CA. Remote Wazuh connections require HTTPS and certificate verification. `WAZUH_ALERTS_PATH` may override the alert API path (default `security/alerts`).

SentinelX can capture bounded Wazuh agent inventory and alert summaries as evidence candidates. Captured snapshots remain pending until reviewed. Wazuh alert records are investigation leads and do not establish control compliance or non-compliance. Failed integrations are reported as unavailable/error; SentinelX does not fabricate inventory or evidence.

## API overview

The FastAPI service exposes interactive OpenAPI documentation at `/docs` when running locally. Major route groups include:

| Route group | Purpose |
|---|---|
| `/api/health` | API/database health check |
| `/api/v1/auth/*` | Bootstrap, login, current session, logout |
| `/api/v1/users` | User administration |
| `/api/v1/audit` | Audit records |
| `/api/events` and related routes | Event ingestion, search, alerts, rules, notes, sources and metrics |
| `/api/v1/agents/*` | Agent enrollment, heartbeat, event batches, inventory and revocation |
| `/api/compliance/*` | Frameworks, controls, mappings, evidence, assessments, findings, tasks, Wazuh and reports |

See [`docs/API.md`](docs/API.md) for the API surface and authentication overview. The live Swagger schema is the authoritative request/response reference for the running version.

## Testing

Run backend and collector tests from the repository root after installing backend dependencies:

```bash
# Windows PowerShell
$env:PYTHONPATH = "backend"
python -m pytest backend\tests agents\tests -q

# Linux/macOS
PYTHONPATH=backend python -m pytest backend/tests agents/tests -q
```

Build the frontend:

```bash
cd frontend
npm ci
npm run build
```

Tests cover API health/schema/rule behavior, authentication, agent enrollment and batch behavior, revocation, compliance workflows, and collector parser fixtures. They do not prove live Windows Event Log access, live Linux log permissions, all detection boundaries, PostgreSQL concurrency/performance, or a production TLS deployment.

## Configuration

Copy `.env.example` to `.env` and set values appropriate to your environment.

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | SQLAlchemy database URL; local default is SQLite |
| `CORS_ORIGINS` | Comma-separated allowed browser origins |
| `VITE_API_URL` | Frontend API base URL at build time |
| `POSTGRES_PASSWORD` | PostgreSQL password for Compose |
| `AGENT_ENROLLMENT_TOKEN` | Shared bootstrap secret for agent enrollment |
| `SENTINELX_ADMIN_TOKEN` | Admin-only agent inventory/revocation token |
| `SENTINELX_BOOTSTRAP_TOKEN` | One-time initial admin setup token |
| `SENTINELX_EVIDENCE_DIR` | Optional durable compliance evidence path |
| `WAZUH_API_URL` | Optional Wazuh API base URL |
| `WAZUH_API_USER` / `WAZUH_API_PASSWORD` | Optional Wazuh credentials |
| `WAZUH_API_CA_BUNDLE` | Optional trusted CA bundle path |

Never commit real `.env` files, credentials, private keys, databases, or evidence artifacts.

## Security notes

- Use HTTPS for any remote deployment and agent traffic; terminate TLS at a trusted reverse proxy/load balancer.
- Restrict API and dashboard network exposure; do not expose development servers directly to the public internet.
- Use unique, high-entropy secrets and a secret manager for shared environments.
- Protect database files, PostgreSQL volumes, backups, evidence directories, and endpoint credential/state files.
- Use least-privilege OS accounts and grant only the log-reading permissions required by the collector.
- Configure backups, retention, monitoring, rate limiting appropriate to your topology, and incident response procedures.
- Raw event messages may contain personal data, secrets, or other sensitive information. Apply access controls and retention policies.
- Do not execute commands or scripts found in event messages. SentinelX treats logs as data.

Read [`SECURITY.md`](SECURITY.md) before deploying or reporting a vulnerability.

## Known limitations

- SentinelX is a lab-scale project and needs operational hardening before production use.
- Linux and Windows collectors are implemented, but live endpoint access depends on host permissions and has not been validated by the cross-platform parser tests.
- PostgreSQL Compose deployment is configured, but PostgreSQL integration/load behavior is not claimed as production-tested.
- SQLite is suitable for local development, not concurrent multi-host workloads.
- WebSocket streaming and comprehensive audit coverage are not implemented.
- Detection rules are heuristic, may produce false positives/negatives, and depend on normalized event vocabulary.
- Wazuh integration is optional and limited to inventory/alert summary evidence workflows.
- Framework catalog requirement text is not redistributed; users must import authorized source data.

## Roadmap

Potential next steps (not promises of current functionality):

- PostgreSQL integration and concurrency test coverage.
- Detection tuning, rule testing, suppression windows, and richer correlation.
- Retention and archival policies for events, alerts, audit data, and evidence.
- Notification integrations and analyst escalation workflows.
- Deployment hardening guide, reverse-proxy examples, and operational health metrics.
- Additional endpoint sources and structured integration adapters.
- More comprehensive audit coverage and evidence provenance controls.

## Contributing

Bug reports, documentation improvements, test cases, and feature proposals are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Please do not include real logs, secrets, personal information, or production evidence in issues or test fixtures.

## License

See [LICENSE](LICENSE) for the license applying to this repository.
