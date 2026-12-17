# API overview

The live OpenAPI/Swagger UI at `/docs` is the definitive contract for the running revision. This document is a route-family guide, not a substitute for the generated schema.

## Authentication

- Bootstrap the first administrator through `/api/v1/auth/bootstrap` using the configured setup token.
- Authenticate dashboard users through `/api/v1/auth/login`; use the returned bearer token for protected dashboard routes.
- Agent enrollment uses `POST /api/v1/agents/enroll` with `X-Enrollment-Token`; agents then use their per-agent bearer credential for heartbeat and event batches.
- Agent inventory and revocation operations use `SENTINELX_ADMIN_TOKEN`.

## Route families

| Prefix | Main operations |
|---|---|
| `/api/health` | Service/database health |
| `/api/v1/auth` | Bootstrap, login, session identity, logout |
| `/api/v1/users` | User list and user creation |
| `/api/v1/audit` | Audit record retrieval |
| `/api/events` | Event ingestion and event operations |
| `/api/alerts` | Alert workflow and investigation |
| `/api/rules` | Detection rule management |
| `/api/sources` | Source metadata |
| `/api/v1/agents` | Enrollment, heartbeat, batch upload, inventory and revocation |
| `/api/compliance` | Frameworks, controls, mappings, assessments, evidence, reviews, findings, remediation, Wazuh and reports |

## Local inspection

Start the backend and open `http://localhost:8000/docs`. Use a test environment and synthetic event data. Do not paste production tokens or sensitive logs into shared documentation or issue reports.
