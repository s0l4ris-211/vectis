<div align="center">

<img src="assets/logo.png" alt="Vectis" width="620">

### API Security Testing & Assessment Platform

**Discover. Test. Validate. Report.**

A self-hosted API security assessment platform combining automated DAST checks with a manual HTTP testing workspace, structured findings, and exportable reports.

[Features](#features) · [Architecture](#architecture) · [Installation](#installation) · [Usage](#usage) · [Screenshots](#screenshots) · [Security](#security) · [License](#license)

</div>

---

## Overview

Vectis is a self-hosted platform for assessing the security of APIs. It combines an automated scan engine with a manual request repeater, target authentication profiles, API-definition import, finding triage, compliance-oriented views, and report export.

The application is designed to run as a Docker Compose stack. The frontend is served by nginx and communicates with the FastAPI backend through an `/api` reverse proxy. PostgreSQL stores application data.

> **Important:** Vectis is an assessment aid, not a guarantee that an API is secure. Automated checks have limitations and may produce false positives or miss vulnerabilities. Validate findings manually before making risk or compliance decisions.

## Features

### Automated API security testing

The scan engine includes checks mapped to the OWASP API Security Top 10 (2023), including:

- Broken Object Level Authorization (BOLA)
- Broken Function Level Authorization (BFLA)
- Broken Authentication checks, including malformed/tampered bearer-token cases and JWT `alg:none` acceptance testing
- Broken Object Property Level Authorization checks, including excessive data exposure and mass assignment
- Unrestricted Resource Consumption / rate-limiting checks
- Server-Side Request Forgery (SSRF) checks
- Injection checks covering query parameters, path segments and JSON body fields, including SQLi, NoSQLi and command-injection-oriented probes
- Security misconfiguration checks
- Improper inventory management checks, including probes for commonly exposed documentation and operational endpoints
- Additional cardholder-data exposure checks for Luhn-valid payment-card numbers and CVV/security-code fields

Noise-prone checks use confirmation requests before reporting reproducible findings. Detection is still dependent on target behavior, endpoint coverage, authentication configuration and scan scope.

### Scan management

- `regular` scan mode for a faster baseline
- `custom` mode for selecting individual modules
- `deep` mode with broader checks and confirmation retries
- `all` mode for all available modules and endpoints
- Bulk scans across multiple configured targets
- Reusable test suites containing selected modules
- Scan history, status and finding summaries

### Authentication and API import

Target authentication options include:

- API key
- Bearer token
- Cookie
- HTTP Basic authentication
- Login-flow authentication with token extraction
- Locally generated JWT bearer tokens
- OAuth 2.0 Client Credentials

Import API definitions from:

- OpenAPI / Swagger JSON or YAML files
- Postman collection JSON files
- A specification URL
- Pasted specification text
- A Git repository through the CLI importer (`cli/import_from_git.py`)

### Manual testing workspace

The Repeater provides a Burp-style workflow for sending and inspecting HTTP requests:

- Edit and resend requests
- Inspect pretty, raw, header and rendered responses
- Review the sent request
- Reuse the target's configured authentication
- Work with imported endpoint variables
- View request history
- Handle multipart form-data requests and file uploads

### Findings, reports and integrations

- Finding triage and evidence review
- Severity and CVSS-oriented report details
- HTML, PDF and XML report export
- DefectDojo Generic Findings Import API integration
- Dashboard views for targets, scans, findings and severity distribution
- Threats view derived from assessment findings (not live network traffic monitoring)

### Access control and auditability

- Built-in `admin`, `tester` and `viewer` roles
- Custom roles based on granular permissions
- Backend route-level permission enforcement
- Append-only audit event records for key user and application actions

### Compliance-oriented mapping

The application includes control-area cross-references for:

- Bangladesh Bank ICT Security Guideline v4.0 (2023)
- PCI DSS v4.0

These mappings are reference aids, not legal opinions, certification, or an authoritative determination of compliance. Verify exact clauses and applicability against the official documents and your organization's compliance team before using them in formal submissions.

## Architecture

```text
Browser
   |
   v
Frontend (React, served by nginx)
   |
   | /api reverse proxy
   v
Backend (FastAPI)
   |             \
   v              v
PostgreSQL     API targets
                  |
                  +-- Optional DefectDojo integration
                  +-- Optional Git server access for CLI spec import
```

Main components:

| Component | Technology | Responsibility |
|---|---|---|
| Frontend | React, Vite, Tailwind CSS | Web interface |
| Web server | nginx | Static frontend hosting and `/api` reverse proxy |
| Backend | Python, FastAPI | API, authentication, scan orchestration, findings and reports |
| Database | PostgreSQL 16 | Persistent application data |
| Deployment | Docker Compose | Local or self-hosted deployment |

## Requirements

The project's `SYSTEM_REQUIREMENTS.md` contains the host requirements and deployment notes.

Typical minimum host resources:

| Resource | Minimum | Recommended |
|---|---:|---:|
| CPU | 2 vCPU | 4+ vCPU |
| RAM | 4 GB | 8–16 GB |
| Free disk | 20 GB | 50+ GB |
| Docker | Docker Engine 24+ | Current supported release |
| Compose | Docker Compose v2 | Current supported release |

A current Chrome, Firefox or Edge browser is recommended.

Building images requires access to the required base images and package registries. After images have been built, the runtime stack can operate in a restricted or offline environment, provided it can reach the API targets and any integrations you configure.

## Installation

### 1. Get the source

```bash
git clone https://github.com/s0l4ris-211/vectis.git
cd apisec-dast
```

If you downloaded a source archive instead, extract it and enter the project directory.

### 2. Configure environment variables

```bash
cp .env.example .env
```

Edit `.env` and set strong, unique values before starting the platform:

```dotenv
POSTGRES_PASSWORD=REPLACE_WITH_A_LONG_RANDOM_DATABASE_PASSWORD
JWT_SECRET=REPLACE_WITH_A_LONG_RANDOM_SECRET
ADMIN_EMAIL=admin@example.com
ADMIN_PASSWORD=REPLACE_WITH_A_STRONG_ADMIN_PASSWORD
APP_PORT=8080
BACKEND_HOST_PORT=18000
```

Do not commit `.env`. The repository includes `.env.example` for configuration guidance only. Never reuse example values in a real deployment.

Generate a strong JWT secret, for example:

```bash
openssl rand -hex 32
```

### 3. Build and start

```bash
docker compose build
docker compose up -d
```

Check service status:

```bash
docker compose ps
docker compose logs -f
```

### 4. Open Vectis

Open:

```text
http://localhost:8080
```

Sign in using the `ADMIN_EMAIL` and `ADMIN_PASSWORD` values configured in `.env`.

The backend API is mapped to a loopback-only host port by default. API documentation is available at:

```text
http://localhost:18000/docs
http://localhost:18000/redoc
```

If you change `BACKEND_HOST_PORT`, use that port instead.

### 5. Stop the platform

```bash
docker compose down
```

To stop and remove the persistent database and upload volumes as well:

```bash
docker compose down -v
```

**Warning:** `docker compose down -v` deletes persistent application data. Back up anything you need before running it.

## Usage

A typical assessment workflow:

1. **Add a target:** Create a target with its base URL.
2. **Configure authentication:** Select the authentication method required by the API.
3. **Import the API definition:** Upload an OpenAPI/Swagger file or Postman collection, provide a specification URL, paste a specification, or use the Git importer.
4. **Run a scan:** Choose `regular`, `custom`, `deep` or `all`, as appropriate for the authorized test scope.
5. **Review findings:** Inspect evidence, validate results and triage false positives or accepted risks.
6. **Perform manual testing:** Use the Repeater to investigate endpoints and reproduce behavior.
7. **Export or integrate:** Generate HTML/PDF/XML reports or push findings to a configured DefectDojo engagement.

Only scan systems for which you have explicit authorization. Configure scan scope and intensity to avoid service disruption.

## Screenshots

### Login
![Vectis login](assets/screenshots/1.png)

### Dashboard
![Vectis dashboard](assets/screenshots/2.png)

### Test Suites
![Vectis test suites](assets/screenshots/3.png)

### Audit Log
![Vectis audit log](assets/screenshots/4.png)

### Targets
![Vectis targets](assets/screenshots/5.png)

### Repeater
![Vectis repeater](assets/screenshots/6.png)

### Findings
![Vectis findings](assets/screenshots/7.png)

### Threats
![Vectis threats](assets/screenshots/8.png)

### Compliance
![Vectis compliance](assets/screenshots/9.png)

### Dashboard Analytics
![Vectis dashboard analytics](assets/screenshots/10.png)

## Configuration and deployment notes

- Review `SYSTEM_REQUIREMENTS.md` for resource, port and host requirements.
- Review `docker-compose.override.yml.example` for connecting the backend to another Docker network when testing a containerized target.
- For offline deployments, build and export the required Docker images on a connected build host, transfer them through your approved process, then load them in the restricted environment.
- Restrict access to the web interface and backend ports using host firewall rules and network segmentation.
- Use TLS termination through an approved reverse proxy when exposing the platform beyond a trusted local environment.
- Store backups securely and test restoration procedures.
- Rotate credentials if they are exposed or suspected to be compromised.

## Known limitations

The following are not implemented in the current source version:

- Passive or proxy-mode traffic-based endpoint discovery
- Automated value-level sensitive-data classification
- OAuth 2.0 Authorization Code flow (Client Credentials is implemented)
- Risk scoring
- Scheduled or recurring scans
- AD/LDAP authentication for Vectis users
- Live/runtime traffic-based threat detection; the Threats view is based on scan findings
- A full database migration framework such as Alembic; the current schema synchronization is additive and does not handle every kind of schema change

SSRF checks cannot always prove that a backend made an outbound request without an out-of-band collaborator under your control. Treat such results accordingly.

See `ROADMAP.md` for planned work and additional details.

## Security

Please do not report vulnerabilities publicly with sensitive exploit details. See [SECURITY.md](SECURITY.md) for the reporting process.

Before deploying:

- Replace all default/example credentials and secrets.
- Keep `.env`, private keys, database dumps and real assessment data out of Git.
- Do not store production API tokens in source files or screenshots.
- Run Vectis only in a controlled environment and test only authorized targets.
- Keep the host, Docker images and dependencies updated.

## Contributing

Vectis is currently distributed under a proprietary, all-rights-reserved license. Public contributions are not automatically accepted or licensed for redistribution. Contact the copyright holder before submitting patches, redistributing modified copies or proposing a collaboration.

## License

Copyright (c) 2026 Vectis Project. All rights reserved.

This repository is proprietary software. No permission is granted to use, copy, modify, merge, publish, distribute, sublicense, or sell copies of the Software without prior written permission from the copyright holder, except where applicable law provides otherwise.

See [`LICENSE`](LICENSE) for the full terms.

---

<div align="center">

**Vectis — API Security Testing & Assessment Platform**

</div>
