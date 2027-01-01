# SentinelSOC
### SOC Overview

![SOC Overview](screen/1.png)

**A hands-on Security Operations Center platform for threat detection, investigation, and incident response.**

SentinelSOC is a cybersecurity engineering project that brings several parts of a Security Operations Center (SOC) together in one platform. It collects security events, identifies suspicious activity, correlates alerts, maps threats to MITRE ATT&CK, and gives analysts a dashboard for investigating and responding to incidents.

I started this project because I wanted to go beyond learning individual security tools and understand how they work together. My goal was to build a system where I could follow the entire lifecycle of a security event: from the original log entry, through detection and investigation, to an authorized response and a documented outcome.

The project combines Python backend development, Linux security monitoring, PostgreSQL, machine learning, network security, incident response, and DevSecOps. It is designed for a controlled local laboratory and serves as my cybersecurity engineering portfolio project.

## Contents

- [What SentinelSOC does](#what-sentinelsoc-does)
- [System architecture](#system-architecture)
- [Technology stack](#technology-stack)
- [Security investigation walkthrough](#security-investigation-walkthrough)
- [Machine learning](#machine-learning)
- [Incident response and access control](#incident-response-and-access-control)
- [Running the project](#running-the-project)
- [Repository structure](#repository-structure)
- [Testing and security](#testing-and-security)
- [Limitations and future work](#limitations-and-future-work)

## What SentinelSOC does

| Capability | Description |
| --- | --- |
| Security event collection | Processes authentication logs, network security alerts, and endpoint security events through a normalized event model. |
| Threat detection | Identifies suspicious authentication patterns and other security-relevant behavior using detection rules. |
| Alert correlation and triage | Connects related events, assigns severity and risk scores, and supports analyst investigation. |
| MITRE ATT&CK | Associates observed behavior with known adversary techniques and displays mappings from events and alerts. |
| Network and endpoint security | Supports network alert analysis, Linux monitoring, and Wazuh file integrity monitoring workflows. |
| Threat intelligence | Supports IP reputation lookups, indicators of compromise, and event enrichment. |
| Vulnerability management | Maintains asset, software, and vulnerability records and tracks remediation. |
| AI and machine learning | Scores security activity across time windows to identify experimental anomalies. |
| Incident response (SOAR) | Creates incidents from alerts, records investigation notes, and coordinates response requests and approval. |
| SOC dashboard | Provides a React-based interface for investigating events, alerts, threats, incidents, and ML assessments. |
| Identity and audit | Supports authenticated access, role-based permissions, session management, and security audit records. |
| DevSecOps | Uses containerized deployment, automated tests, dependency auditing, and GitHub Actions CI. |

## System architecture

SentinelSOC uses a modular architecture so that collection, detection, investigation, and response can evolve separately. The backend is responsible for processing security data and enforcing authorization; the frontend provides the analyst's working environment.

```mermaid
flowchart TD
    A["Linux / SSH logs"] --> D["Collectors and normalization"]
    B["Suricata network alerts"] --> D
    C["Wazuh endpoint / FIM events"] --> D
    S["Synthetic laboratory events"] --> D
    D --> E["FastAPI backend"]
    E --> F["Detection and correlation"]
    E --> G[("PostgreSQL")]
    F --> G
    F --> H["Risk scores and MITRE ATT&CK"]
    H --> G
    G --> I["ML feature extraction and scoring"]
    I --> G
    G --> E
    J["Threat intelligence and vulnerability management"] <--> E
    K["React / TypeScript SOC dashboard"] <--> E
    E --> L["Incident management and audit history"]
    L --> G
    L --> M["Analyst response request / administrator approval"]
    M -. "Authorized, separate lab workflow" .-> N["SOAR laboratory containment and recovery"]
```

The Docker deployment separates the frontend, backend, and database. Nginx serves the built frontend and provides access to the backend API. PostgreSQL persists security records, incidents, machine learning assessments, and user data. Database migrations are managed with Alembic.

The response execution environment is kept separate from the deployed web application. Approval in the dashboard does not automatically execute network containment.

## Technology stack

| Area | Technologies |
| --- | --- |
| Backend | Python 3.13, FastAPI, Pydantic, SQLAlchemy |
| Database | PostgreSQL 17, Psycopg, Alembic |
| Frontend | React, TypeScript, Vite, Lucide |
| Security monitoring | Linux, SSH authentication logs, Suricata, Wazuh |
| Threat analysis | Detection rules, event correlation, MITRE ATT&CK, IP reputation |
| Machine learning | NumPy, pandas, scikit-learn |
| Authentication | JWT, Argon2 password hashing, role-based access control |
| Deployment | Docker, Docker Compose, Nginx |
| Quality and security | pytest, Ruff, Bandit, pip-audit, npm audit, Trivy |
| CI | GitHub Actions |

## Security investigation walkthrough

For the final laboratory demonstration, I simulated suspicious authentication activity against two fictional hosts. The scenario used synthetic events rather than actual password attacks on external systems.

The detection engine identified repeated authentication failures and a subsequent successful login. The latter is especially important in an investigation because a successful login following several failures can indicate possible account compromise, although it is not proof of compromise on its own.

### Detection results

| Rule | Observed behavior | Severity | Risk score | Alert records |
| --- | --- | --- | ---: | ---: |
| AUTH-001 | Repeated failed authentication | High | 85 | 12 |
| AUTH-003 | Suspicious successful login following repeated failures | High | 95 | 2 |

### MITRE ATT&CK mapping

| Technique | Name | Tactic |
| --- | --- | --- |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Password Guessing | Credential Access |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Initial Access |

### Phase 24 demonstration results

| Metric | Observed result |
| --- | ---: |
| Simulated laboratory hosts | 2 |
| Security event records ingested | 22 |
| High-severity alert records | 14 |
| Incident records synchronized from alerts | 14 |
| MITRE ATT&CK techniques displayed | 2 |
| Machine learning assessments saved | 2 |
| Activity windows flagged as anomalous | 2 |
| Response requests approved | 1 |
| Automated Python tests passed | 616 |

The demonstration followed the workflow of a SOC analyst:

1. Review the incoming security events and generated alerts.
2. Investigate the highest-risk alert and examine its supporting evidence.
3. Review the associated MITRE ATT&CK technique.
4. Compare the rule-based findings with machine learning results.
5. Create and investigate an incident, recording the findings.
6. Request a laboratory response playbook as an analyst.
7. Review and approve the request using an administrator account.
8. Preserve the investigation and response history for reporting.

The alert and incident counts represent platform records, not fourteen separate attacks. The Phase 24 response request reached the approved state; this is not a claim that containment was executed in that demonstration.

## Machine learning

SentinelSOC includes an experimental machine learning pipeline designed to supplement rule-based detection, not replace it.

The pipeline loads recent security events from PostgreSQL, groups them into activity windows, extracts behavioral features, scores the windows, and stores the resulting assessments. An analyst can inspect these assessments alongside conventional security alerts in the dashboard.

During the Phase 24 demonstration, both activity windows were flagged as anomalous, while the predicted class for both was `normal`. This distinction matters: an anomaly flag and a predicted class are different model outputs and should not be treated as confirmation of an attack.

The models were trained on synthetic laboratory data. The demonstration validates that the ML pipeline is connected to the application and can produce persisted assessments, rather than establishing detection accuracy on real-world security data.

## Incident response and access control

The incident response module implements a controlled Security Orchestration, Automation, and Response (SOAR) workflow. It allows analysts to investigate incidents, add notes, update status, and request predefined playbooks.

| Role | Responsibility |
| --- | --- |
| Viewer | Read permitted security information. |
| Analyst | Investigate security alerts, manage incidents, and request response actions. |
| Administrator | Manage users and review privileged response decisions. |

Analysts and administrators have separate responsibilities. Sensitive actions require appropriate authorization, and incident history records investigation notes and response decisions.

In an earlier laboratory exercise, network containment and recovery were tested against a dedicated Docker lab target. In the deployed application, response approval is recorded separately from actual execution. This distinction helps keep the response workflow auditable without exposing general-purpose network control through the web API.

## Running the project

### Prerequisites

- Git
- Docker Desktop or Docker Engine with Docker Compose
- Python 3.13 for local backend development and testing
- Node.js 24 and npm for local frontend development

The project was developed and tested on an Apple Silicon Mac with Docker.

### Clone the repository

```bash
git clone https://github.com/susan-noorzai/soc.git SentinelSOC
cd SentinelSOC
```

### Configure the local deployment

The deployment uses private environment files for the application and database credentials. These are deliberately excluded from Git.

Review `.env.example` for development settings, and use `compose.deploy.yml`, `scripts/compose_deploy.sh`, and the database initialization configuration under `infrastructure/docker/` to determine the deployment-specific settings.

Create the required local `.env.deploy` and `.env.deploy.db` files with appropriate database connection settings, matching credentials, and a strong, unique JWT signing secret as required by the configuration. Do not reuse credentials from other applications or commit these files.

The commands below assume that the deployment environment files have been configured correctly; a fresh clone alone does not contain those private settings.

### Build and start

```bash
bash scripts/compose_deploy.sh up -d --build
bash scripts/compose_deploy.sh ps -a
curl -fsS http://127.0.0.1:8080/health
```

Open the dashboard at:

**http://127.0.0.1:8080**

The health endpoint should return:

```json
{"status":"healthy"}
```

To provision an initial administrator in the configured deployment database, use the project's interactive provisioning script:

```bash
bash scripts/compose_deploy.sh exec backend python -m scripts.create_admin
```

Choose a unique username and a strong password of at least 15 characters. The provisioning script prompts for the password interactively instead of placing credentials in the command line.

### Run the machine learning pipeline

After ingesting laboratory security events, execute the scoring pipeline inside the backend container so that it uses the deployment database:

```bash
bash scripts/compose_deploy.sh exec -T backend \
  python -m ai_engine.phase20.cli score --hours 24
```

Open **AI & Machine Learning** in the dashboard and refresh to inspect the generated assessments.

### Inspect logs or stop the deployment

```bash
bash scripts/compose_deploy.sh logs --tail=100 backend
bash scripts/compose_deploy.sh down
```

Stopping the deployment without the volume-removal option preserves its persistent database volumes.

## Repository structure

```text
SentinelSOC/
├── backend/                    FastAPI application, security and services
├── collectors/                 Security event collection and normalization
├── detection/                  Threat detection rules
├── correlation/                Related event and alert correlation
├── ai_engine/                  Feature extraction, ML training and inference
├── response/                   Incident response and laboratory playbooks
├── integrations/               Security tool and intelligence integrations
├── database/                   Models, repositories and persistence
├── frontend/                   React and TypeScript dashboard
├── infrastructure/docker/      Laboratory and deployment container files
├── config/                     Project configuration
├── scripts/                    Deployment and administration utilities
├── tests/                      Unit, integration and security tests
├── docs/                       Architecture, reports and testing documentation
├── .github/workflows/          GitHub Actions CI
├── Dockerfile.backend
├── compose.deploy.yml
├── requirements.txt
└── requirements-dev.txt
```

## Testing and security

Testing is an important part of this project because a security platform must be evaluated not only on the threats it detects, but also on how it protects its own data, users, and privileged operations.

The Phase 24 local regression run passed **616 Python tests**, with one dependency deprecation warning and no test failures. Ruff checks, database migration consistency checking, and the TypeScript/Vite production build also completed successfully.

### Local development checks

From the repository root, create a virtual environment and install development dependencies:

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
npm --prefix frontend ci
```

With a properly configured, dedicated development/test database available, run:

```bash
ruff check .
ruff format --check .
alembic check
python -m pytest -q
npm --prefix frontend run build
git diff --check
```

Do not run database-dependent tests against a production database.

### Continuous integration and deployment hardening

GitHub Actions automates backend quality and security checks, frontend auditing and builds, and Docker image builds. The Phase 23 CI workflow passed on GitHub, including after its merge into the main branch.

The deployment work also included:

- Separating services and restricting local network exposure.
- Using non-root application containers and an unprivileged Nginx image.
- Excluding private environment files from version control and Docker build contexts.
- Implementing persistent identities, Argon2 password hashing, JWT session invalidation, and role-based access control.
- Running static analysis, dependency audits, and container vulnerability scans.
- Pinning CI actions to commit SHAs.
- Verifying database backup and restoration.

Container scanning identified residual vulnerability findings that were documented rather than ignored. Passing the automated checks does not establish that the platform is vulnerability-free or ready for production.

Additional project documentation:

- [Phase 23 security review](docs/reports/phase23-security-review.md)
- [Phase 24 laboratory demonstration report](docs/reports/phase24-demo.md)
- [GitHub Actions workflow](.github/workflows/ci.yml)

## Limitations and future work

SentinelSOC is a functional cybersecurity laboratory, not a replacement for an enterprise SOC or a production SIEM. Some important limitations and areas for continued development are:

- The machine learning models need validation with diverse, independently labeled security data before operational use.
- Alert correlation and incident grouping can be improved to reduce repetitive records.
- The dashboard refreshes records on demand rather than relying on a continuous live event stream.
- Network and endpoint views display collected records; they do not constitute a real-time packet capture or endpoint agent management platform.
- Threat intelligence coverage could be expanded beyond the existing IP reputation workflows.
- External deployment would require additional vulnerability remediation, HTTPS, operational monitoring, scalability testing, and a formal security review.

All simulations and response experiments should remain within systems that the operator owns or has explicit permission to test.
## Application Screenshots

The following screenshots demonstrate SentinelSOC's capabilities within a controlled security laboratory environment.

## Application Screenshots

The following screenshots demonstrate SentinelSOC's capabilities within a controlled security laboratory environment.


### Security Monitoring and Investigation

| Security Events | Event Investigation |
| :---: | :---: |
| ![Security Events](screen/2.png) | ![Event Investigation](screen/3.png) |

| Security Alerts | Incident Response |
| :---: | :---: |
| ![Security Alerts](screen/4.png) | ![Incident Response](screen/5.png) |

### Additional Dashboard Features

| | |
| :---: | :---: |
| ![SentinelSOC Dashboard](screen/10.png) | ![SentinelSOC Dashboard](screen/11.png) |
| ![SentinelSOC Dashboard](screen/12.png) | ![SentinelSOC Dashboard](screen/13.png) |
| ![SentinelSOC Dashboard](screen/14.png) | ![SentinelSOC Dashboard](screen/15.png) |
| ![SentinelSOC Dashboard](screen/16.png) | ![SentinelSOC Dashboard](screen/17.png) |
## About the project

What I value most about SentinelSOC is that it connects software engineering with practical cybersecurity work. Building it helped me understand why a detection rule alone is not enough: security teams also need reliable event data, useful evidence, investigation workflows, access controls, and a safe way to respond.

I built this platform to develop hands-on experience across security engineering, backend systems, security automation, and defensive AI. I intend to continue improving it as I deepen my experience in these areas.

**Author:** Susan Noorzai  
**Repository:** [github.com/susan-noorzai/soc](https://github.com/susan-noorzai/soc)
