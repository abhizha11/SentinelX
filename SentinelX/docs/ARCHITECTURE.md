# SentinelX architecture

## Components

1. **Endpoint collectors** — Linux collector reads configured auth/system log sources and optionally journald; Windows collector reads configured Event Log channels using pywin32. Both maintain local checkpoints and submit bounded batches.
2. **FastAPI service** — validates requests, authenticates dashboard users and agents, normalizes events, persists records, evaluates detection rules, and exposes REST endpoints.
3. **Persistence** — SQLAlchemy models with Alembic migrations. SQLite is the local default; Docker Compose provisions PostgreSQL 16. Compliance evidence is stored on disk separately from relational metadata.
4. **Detection layer** — evaluates configured rule conditions and associates alerts with supporting event identifiers. Active alerts are deduplicated by rule and source IP.
5. **Dashboard** — React + TypeScript SPA consumes the API and presents metrics, event search, alerts, rule controls, notes, source/agent views, and compliance workflows.
6. **Compliance services** — manage internal controls, framework catalog metadata, mappings, evidence, assessments, reviews, findings, remediation tasks, and report exports. Optional Wazuh data can be captured as pending evidence.

## Event lifecycle

```mermaid
sequenceDiagram
  participant Agent
  participant API
  participant Normalize
  participant DB
  participant Detector
  Agent->>API: Authenticated event batch
  API->>Normalize: Validate and normalize
  Normalize->>DB: Persist events / batch identity
  Normalize->>Detector: Evaluate event
  Detector->>DB: Create or update evidence-linked alert
  API-->>Agent: Acknowledge accepted batch
  Agent->>Agent: Advance checkpoint after acknowledgement
```

## Trust boundaries

- Endpoint-to-server communication must use HTTPS outside localhost development.
- Agent bootstrap tokens, agent credentials, dashboard sessions, and administrator tokens are separate credentials with different purposes.
- Log messages are untrusted input and must never be executed.
- Uploaded compliance evidence is untrusted content; retain it in protected storage and validate before review.
- Wazuh data is external evidence input and remains pending until independent review.

## Storage and operational model

SQLite uses WAL mode and a busy timeout for local use. Keep its database on a local non-synced disk path. Docker Compose uses PostgreSQL and named volumes for database and evidence persistence. Back up both database and evidence storage together.
