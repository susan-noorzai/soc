# Phase 16 — Wazuh Integration

## Implemented

- Wazuh 5 normalized authentication telemetry
- File integrity event normalization
- Dedicated Wazuh collector credentials
- Machine ingestion authorization
- Source and hostname restrictions
- Shared authenticated collector transport
- Offline JSON Lines replay collector
- Stable event identification
- Persistent event storage and deduplication
- Synthetic integration and correlation testing

## Infrastructure limitation

The current Mac has insufficient available storage for the
recommended full Wazuh deployment.

The integration has therefore been developed using controlled
synthetic Wazuh telemetry.

## Remaining live validation

- Deploy Wazuh manager, indexer and dashboard
- Register a real Linux agent
- Verify live authentication event generation
- Verify live file integrity monitoring
- Implement authenticated indexer polling
- Validate the actual Wazuh event format against the adapter

## Operational considerations

Do not collect the same authentication logs through both Wazuh
and the direct SSH collector without cross-source deduplication.

Synthetic telemetry is not evidence of a live Wazuh deployment.
