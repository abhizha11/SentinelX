# Security policy

## Supported use

SentinelX is a lab-scale security monitoring and compliance assessment project. Do not expose an unreviewed deployment to the public internet or use it as the sole security control for a production environment.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the repository maintainer rather than publishing exploit details in a public issue. Include the affected version/commit, impact, reproduction steps using a local test environment, and any suggested mitigation. Do not include real credentials, customer data, private logs, or personal information.

If no private security contact is configured on the GitHub repository yet, enable GitHub Security Advisories after creating the repository and use its private reporting workflow.

## Deployment security checklist

- [ ] Use HTTPS for remote dashboard, API, agent enrollment, and event upload traffic.
- [ ] Replace every example secret with a unique high-entropy secret.
- [ ] Keep `.env`, database files, evidence files, private keys, and agent credentials out of version control.
- [ ] Restrict API, database, and dashboard network access. Do not publish the PostgreSQL port unnecessarily.
- [ ] Protect database backups and the evidence directory.
- [ ] Use least-privilege service identities and log-reader permissions.
- [ ] Configure retention, backup, monitoring, and recovery procedures.
- [ ] Review access roles and revoke unused users/agents.
- [ ] Treat raw logs and uploaded evidence as sensitive untrusted data.
- [ ] Validate the deployment and integrations before operational use.

## Scope notes

The project has not been represented as independently audited or penetration-tested. Automated tests do not establish production security, PostgreSQL performance, or complete coverage of operating-system event collection.
