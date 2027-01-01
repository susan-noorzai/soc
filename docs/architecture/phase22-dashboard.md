# Phase 22: SentinelSOC Frontend Dashboard

## Technology stack

- React
- TypeScript
- Vite
- Lucide icons
- Existing FastAPI REST API
- Existing PostgreSQL database

## Architecture

The frontend communicates with the existing
SentinelSOC API using JSON over HTTP.

The local Vite server proxies API requests to
127.0.0.1:8000 during development.

Authentication uses existing JWT access tokens.
Tokens are held in application memory and are not
persisted in localStorage or source files.

Server-side authorization remains authoritative.
Role-based frontend controls supplement but do not
replace backend permission enforcement.

## Dashboard modules

- SOC overview
- Security events
- Security alerts
- Alert investigation workflows
- Incident response
- Playbook requests and approvals
- Network security events
- Endpoint asset inventory
- Software inventory
- Vulnerability findings
- IP reputation lookup
- MITRE ATT&CK observations
- Machine learning assessments
- Notifications
- JSON security reports
- User administration
- Security audit history

## Starting the dashboard

Start the existing backend and PostgreSQL.

From the frontend directory:

    npm install
    npm run dev

Open:

    http://127.0.0.1:5173

## Production build

    npm run build

## Security boundaries

Real containment execution and rollback are not
exposed as general browser commands.

SOAR containment remains restricted to the
approved disposable Docker laboratory and
authorized local CLI.

The application presents actual returned data.
Statistics derived from loaded records are labeled
as loaded records rather than global totals.

## Current limitations

Network monitoring uses existing network security
events rather than a live packet capture interface.

Threat intelligence uses the existing IP reputation
API. Domain and file hash reputation require
corresponding backend endpoints.

Asset inventory does not represent live Wazuh
agent connectivity unless supported by future APIs.

Frontend refresh is manual. The backend does not
currently provide a live streaming endpoint.

Production HTTPS deployment, frontend security
headers, dependency scanning and CI integration
are planned for Phase 23.

## Verification

Record the TypeScript production build and browser
verification results after they have been performed.
