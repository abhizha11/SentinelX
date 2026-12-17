# Compliance workspace notes

## Purpose and scope

The workspace is an internal control assessment aid. It is designed to track controls owned by the organization, evidence submitted against those controls, assessments, independent review decisions, findings, remediation tasks, and exports. It does not certify an organization or provide an independent audit opinion.

## Framework catalog

The built-in catalog contains framework metadata for NIST CSF 2.0, CIS Controls 8.1, ISO/IEC 27001:2022, SOC 2 (AICPA Trust Services Criteria), and OWASP Top 10:2021. Requirement text is not bundled. Import a CSV catalog only when the organization is authorized to use and redistribute the source material. Verify version, provenance, and mappings before relying on reports.

CSV import columns: `control_id,title,description,source_ref`. Imports are bounded to 2 MiB and 5,000 rows.

## Assessment score

`(Compliant + 0.5 × Partially Compliant) / Assessed applicable controls × 100`

Insufficient Evidence contributes zero. Not Assessed and Not Applicable are excluded. A zero denominator yields Not available.

## Evidence handling

Accepted upload formats: PDF, CSV, JSON, TXT, LOG. Maximum upload size: 3 MiB. Evidence records retain SHA-256 hashes. Default storage is `backend/compliance-evidence`; deployments should set `SENTINELX_EVIDENCE_DIR` to a protected persistent volume. Back up evidence and database together.

Evidence is untrusted input. Review provenance, relevance, date, scope, and integrity. The application enforces independent review for evidence verification and assessment approval: a user cannot approve their own work. Wazuh snapshots are pending evidence until reviewed and are not conclusive proof of control effectiveness.
