# Contributing

Thanks for helping improve SentinelX. Contributions can include bug fixes, documentation, parser fixtures, tests, accessibility improvements, and carefully scoped features.

## Before you start

1. Search existing issues and pull requests.
2. For larger changes, open an issue describing the problem and proposed approach.
3. Never include credentials, production logs, private evidence, personal data, or customer information. Use synthetic fixtures.

## Development checks

Backend and agent tests:

```bash
PYTHONPATH=backend python -m pytest backend/tests agents/tests -q
```

Frontend build:

```bash
cd frontend
npm ci
npm run build
```

## Pull requests

- Keep changes focused and explain the reason for the change.
- Add or update tests for behavior changes.
- Update documentation and configuration examples when needed.
- Do not commit `.env`, databases, evidence uploads, virtual environments, `node_modules`, or build output.
- Describe any security or migration implications clearly.
