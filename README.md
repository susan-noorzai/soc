# SentinelSOC

## AI-Enhanced Security Operations Center

Author: Susan Noorzai

Version: 0.1.0

Status: Initial Development

## Overview

SentinelSOC is a defensive cybersecurity engineering
platform designed for security monitoring, event
normalization, threat detection, incident correlation,
and AI-assisted anomaly detection.

## Initial Components

- Security event schema
- Input validation
- Rule-based risk scoring
- FastAPI backend
- Automated unit and integration tests

## Planned Components

- Ubuntu Linux security laboratory
- Wazuh SIEM integration
- Suricata network monitoring
- PostgreSQL database
- MITRE ATT&CK mapping
- Sigma detection rules
- Machine learning anomaly detection
- React security dashboard
- Incident response automation
- Authentication and authorization
- Docker deployment

## Run Locally

    source .venv/bin/activate
    python -m pip install -r requirements-dev.txt
    python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

## Testing

    python -m pytest

## Security

This project is intended for defensive cybersecurity
and authorized security testing.

Initial test events are synthetic. The development API
must remain local until security controls are implemented.

Test results must be verified before being documented
as successful.
