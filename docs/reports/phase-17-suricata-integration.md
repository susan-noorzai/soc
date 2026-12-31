# Phase 17 - Suricata Integration

## Implemented

- Suricata EVE JSON normalization
- IPv4 and IPv6 validation
- UTC timestamp normalization
- Dedicated machine credentials
- Collector source and hostname authorization
- Network alert ingestion
- Authenticated offline replay
- Stable event identification
- Persistent event storage and deduplication

## Laboratory validation

- Native Suricata installation on macOS
- Controlled loopback UDP packet capture
- Custom benign laboratory detection rule
- Actual Suricata-generated EVE JSON output
- Authenticated SentinelSOC ingestion
- Database persistence and replay verification

## Limitations and remaining work

- Continuous network monitoring is not yet implemented
- Custom laboratory rule is not a comprehensive IDS ruleset
- Dedicated Suricata authorization integration tests remain
- Network-specific risk scoring requires further validation
- Remote sensor deployment requires additional hardening
- Live Wazuh deployment remains pending

## Next phase

Threat intelligence integration.
