# Phase 11: Behavioral Threat Correlation and Alert Generation

## Project Information

- Project: SentinelSOC
- Author: Susan Noorzai
- Domain: Cybersecurity Engineering
- Component: Behavioral Detection and Alert Management
- Verification date: December 30, 2026

## Objective

Implement a database-backed security correlation engine
that automatically identifies suspicious authentication
behavior and generates persistent security alerts.

## Implemented Capabilities

- Historical authentication event analysis
- Configurable detection thresholds
- Independent correlation time windows
- SSH brute-force detection
- Password spraying detection
- Suspicious successful login detection
- MITRE ATT&CK enrichment
- Evidence-backed security alerts
- Deterministic alert fingerprints
- Persistent PostgreSQL alert storage
- Alert retrieval and filtering through REST APIs
- Duplicate event prevention
- Atomic event and alert transactions
- PostgreSQL advisory transaction locking
- Transaction rollback on processing failure

## Detection Rules

| Rule | Detection | MITRE ATT&CK | Risk |
|---|---|---|---|
| AUTH-001 | Password guessing | T1110.001 | 85 |
| AUTH-002 | Password spraying | T1110.003 | 90 |
| AUTH-003 | Suspicious successful login | T1078 | 95 |

## Architecture

Security Event
  -> Normalization
  -> Detection and Risk Scoring
  -> Event Persistence
  -> Historical Correlation
  -> Alert Generation
  -> MITRE ATT&CK Enrichment
  -> Persistent Alert Storage
  -> Security Alert REST API

## Engineering Design

Event ingestion and alert persistence share a single
database transaction. If alert processing fails, the
transaction is rolled back to prevent partial storage.

PostgreSQL advisory transaction locks serialize
authentication correlation for matching host and
source IP scopes.

Deterministic fingerprints prevent duplicate alerts
with identical evidence sets.

## Verified Testing Results

- Total automated tests: 155
- Passed: 155
- Failed: 0
- Warnings: 1
- Execution time: 0.91 seconds
- Ruff code quality: Passed
- Alembic schema consistency: Passed
- Dependency health: Passed
- Database migration: d642b781a118 (head)

## Known Limitations

- Dedicated concurrency stress testing is pending.
- Overlapping detection windows may generate
  multiple related alerts.
- Out-of-order event reconciliation is pending.
- Cross-host correlation is not implemented.
- Alert lifecycle management is pending.
- API authentication and authorization are pending.
- A Starlette TestClient deprecation warning remains.
- Production-scale performance has not been validated.

## Next Phase

Implement alert lifecycle management, analyst
investigation workflows, incident aggregation,
and security operations dashboard capabilities.

