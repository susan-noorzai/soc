# SentinelSOC — Phase 9

## Event Normalization and Security Classification

Author: Susan Noorzai

## Objective

Implement a standardized security event processing
pipeline with rule-based risk classification,
detection evidence, and MITRE ATT&CK integration.

## Components

- Pydantic security event schema
- UTC timestamp normalization
- Original SSH timestamp preservation
- FastAPI event analysis endpoint
- Rule-based detection engine
- Risk scoring and severity classification
- MITRE ATT&CK technique catalog
- MITRE technique mapping interface
- Backend-generated detection evidence

## Security Design

Client-supplied risk scores, severity classifications,
MITRE techniques, and detection evidence are replaced
by backend-generated classification results.

Generic authentication and network events do not
automatically establish adversarial activity.

## MITRE ATT&CK Catalog

| Technique | Name |
|---|---|
| T1110 | Brute Force |
| T1110.003 | Password Spraying |
| T1078 | Valid Accounts |
| T1021.004 | SSH |
| T1046 | Network Service Discovery |

## Testing

Previously verified automated tests: 56.

Target after enrichment implementation: 77 tests.

Final automated test results: Pending verification.

Live API verification: Pending verification.

Live SSH enrichment: Pending verification.

## Current Limitations

- No persistent database storage yet.
- No stateful event correlation yet.
- No automatic attack technique assignment yet.
- No AI anomaly detection yet.
- Incoming event types and source identities are
  not independently authenticated.
- MITRE catalog contains five selected techniques.
- Dependency deprecation warning remains unresolved.

## Next Phase

PostgreSQL database integration and persistent
security event storage.
