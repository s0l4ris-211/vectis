# APISec DAST — API Reference

This is a curated, workflow-organized companion to the live, auto-generated API docs at
**`/docs`** (Swagger UI) and **`/redoc`** on your running backend, and the raw schema at
**`/openapi.json`**. Those three are generated directly from the code, so they're the
source of truth for every field, type, and status code. This document mirrors that same
API but organized around *what you're trying to do* (Discovery, Security Testing, Test
Results, Threat Protection, DAST, User Management) rather than one page per file - the
same structure Akto's public API reference uses.

Every path, method, and field name below was pulled from the actual `app.openapi()`
output of this codebase, not written from memory - if the code changes, re-export
`/openapi.json` and diff it against this file rather than trusting either blindly.

---

## Overview & Authentication

Base URL: whatever you exposed the backend on - `http://localhost:8000` by default in
`docker-compose.yml`, or `/api` from the browser (nginx proxies it).

All endpoints except `POST /auth/login` and `GET /health` require a bearer JWT:

```bash
curl -X POST http://localhost:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "admin@apisec.io", "password": "your-password"}'
```

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "bearer",
  "role": "admin",
  "email": "admin@apisec.io"
}
```

Use it on every subsequent call:

```bash
curl http://localhost:8000/targets \
  -H "Authorization: Bearer <access_token>"
```

Every route is also gated by a **permission string** (see User Management below) -
a 403 with `"Missing required permission: X"` means your role/custom role doesn't
include that permission, not that the token is invalid.

---

## User Management

Covers accounts, built-in roles, and custom roles built from granular permissions.

### Fetch data

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/users/me` | *(any authenticated user)* | Your own role and resolved permission list |
| GET | `/users` | `users:manage` | List all users |
| GET | `/roles` | `roles:manage` | List custom roles |
| GET | `/roles/permissions` | `roles:manage` | The full catalog of permission strings a custom role can be built from |

```bash
curl http://localhost:8000/users/me -H "Authorization: Bearer $TOKEN"
```
```json
{"id": "...", "email": "admin@apisec.io", "role": "admin", "custom_role_id": null,
 "created_at": "2026-09-07T10:00:00", "permissions": ["audit_log:read", "dashboard:read", "..."]}
```

### Modify data

| Method | Path | Permission | Description |
|---|---|---|---|
| POST | `/auth/login` | *(none)* | Exchange email/password for a bearer token |
| POST | `/users` | `users:manage` | Create a user with role `admin`\|`tester`\|`viewer`\|`custom` |
| PATCH | `/users/{user_id}/role` | `users:manage` | Change a user's role/custom role |
| DELETE | `/users/{user_id}` | `users:manage` | Delete a user (not your own account) |
| POST | `/roles` | `roles:manage` | Create a custom role from a list of permission strings |
| DELETE | `/roles/{role_id}` | `roles:manage` | Delete a custom role |

```bash
curl -X POST http://localhost:8000/users \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"email": "reviewer@bank.internal", "password": "TempPass123!", "role": "viewer"}'
```

```bash
curl -X POST http://localhost:8000/roles \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "Scan Runner", "description": "Can run scans but not manage settings",
       "permissions": ["targets:read", "scans:read", "scans:run", "findings:read"]}'
```

**Permission catalog** (from `GET /roles/permissions`): `targets:read`, `targets:write`,
`import:write`, `scans:read`, `scans:run`, `test_suites:read`, `test_suites:write`,
`findings:read`, `findings:write`, `reports:read`, `reports:push`, `dashboard:read`,
`manual:run`, `settings:manage`, `users:manage`, `roles:manage`, `audit_log:read`.

**Built-in roles** (`app/rbac.py` is the source of truth):
- **admin** - every permission.
- **tester** - everything except `settings:manage`, `users:manage`, `roles:manage`, `audit_log:read`.
- **viewer** - read-only: `targets:read`, `scans:read`, `test_suites:read`, `findings:read`, `reports:read`, `dashboard:read`.
- **custom** - whatever permission list the assigned `CustomRole` has.

---

## Discovery

Registering targets, configuring their auth, and building the endpoint inventory -
equivalent to Akto's API Discovery.

### Fetch data

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/targets` | `targets:read` | List all targets |
| GET | `/targets/{target_id}` | `targets:read` | Get one target (includes its auth config) |
| GET | `/targets/{target_id}/endpoints` | `targets:read` | List a target's imported endpoints |

```bash
curl http://localhost:8000/targets/{target_id}/endpoints -H "Authorization: Bearer $TOKEN"
```
```json
[{"id": "...", "method": "GET", "path": "/users/{id}", "summary": "Get user",
  "parameters": [...], "request_body_schema": {}, "tags": [], "source": "openapi"}]
```

### Modify data

| Method | Path | Permission | Description |
|---|---|---|---|
| POST | `/targets` | `targets:write` | Create a target (`name`, `base_url`, `description`) |
| DELETE | `/targets/{target_id}` | `targets:write` | Delete a target and cascade its endpoints/scans/findings |
| PUT | `/targets/{target_id}/auth` | `targets:write` | Set the target's authentication config |
| POST | `/import/spec-text` | `import:write` | Import by pasting raw OpenAPI/Postman JSON or YAML |
| POST | `/import/spec-url` | `import:write` | Fetch and import a spec directly from a URL |
| POST | `/import/spec-file` | `import:write` | Upload a Swagger/OpenAPI or Postman collection file (multipart) |

```bash
curl -X POST http://localhost:8000/targets \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "Core Banking API", "base_url": "https://api.internal.bank/v1", "description": "UAT"}'
```

```bash
curl -X PUT http://localhost:8000/targets/{target_id}/auth \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"auth_type": "jwt_bearer", "jwt_secret": "shared-secret", "jwt_algorithm": "HS256",
       "jwt_payload": {"sub": "scanner", "role": "user"}}'
```

`auth_type` is one of: `none`, `api_key`, `bearer_static`, `cookie_static`, `basic`,
`login_flow`, `jwt_bearer`, `oauth2_client_credentials` - each has its own subset of
fields on `TargetAuthConfigIn` (see `/docs` for the full field list per type).

```bash
curl -X POST http://localhost:8000/import/spec-url \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target_id": "...", "spec_type": "openapi", "url": "https://api.internal.bank/swagger/v1/swagger.json"}'
```

---

## Security Testing

Running scans - equivalent to Akto's API Security Testing.

### Fetch data

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/scans` | `scans:read` | List scans (optionally `?target_id=`) |
| GET | `/scans/{scan_id}` | `scans:read` | Get one scan's status/module list |
| GET | `/scans/modes/available` | `scans:read` | The four scan modes and which modules each runs |
| GET | `/scans/modules/categories` | `scans:read` | Modules grouped by OWASP-style category |
| GET | `/test-suites` | `test_suites:read` | List saved test suites |

```bash
curl http://localhost:8000/scans/modules/categories -H "Authorization: Bearer $TOKEN"
```
```json
{"Broken Object Level Authorization (BOLA)": ["bola"],
 "Broken Authentication (BUA)": ["broken_auth"],
 "Server Side Request Forgery (SSRF)": ["ssrf"], "...": ["..."]}
```

### Modify data

| Method | Path | Permission | Description |
|---|---|---|---|
| POST | `/scans?mode=regular` | `scans:run` | Start a scan (`mode`: `regular`\|`custom`\|`deep`\|`all`, or pass `test_suite_id`) |
| POST | `/scans/bulk?mode=regular` | `scans:run` | Run the same config across multiple `target_ids` at once |
| POST | `/test-suites` | `test_suites:write` | Save a named, reusable module set |
| DELETE | `/test-suites/{suite_id}` | `test_suites:write` | Delete a test suite |

```bash
curl -X POST "http://localhost:8000/scans?mode=deep" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target_id": "...", "name": "Pre-release deep scan"}'
```

```bash
curl -X POST "http://localhost:8000/scans/bulk?mode=custom" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target_ids": ["id-1", "id-2"], "modules_enabled": ["bola", "broken_auth"]}'
```

```bash
curl -X POST http://localhost:8000/test-suites \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "BOLA + Auth only", "modules": ["bola", "broken_auth"]}'
```

Scans run in the background (FastAPI `BackgroundTasks`) - poll `GET /scans/{scan_id}`
for `status` (`queued` → `running` → `completed`/`failed`).

---

## Test Results

Findings and reports - equivalent to Akto's Test Results.

### Fetch data

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/findings` | `findings:read` | List findings, filterable by `scan_id`, `severity`, `status` |
| GET | `/reports/{scan_id}/html` | `reports:read` | HTML report (table of contents + numbered findings) |
| GET | `/reports/{scan_id}/pdf` | `reports:read` | PDF report |
| GET | `/reports/{scan_id}/xml` | `reports:read` | XML report |

```bash
curl "http://localhost:8000/findings?scan_id=...&severity=Critical" -H "Authorization: Bearer $TOKEN"
```

### Modify data

| Method | Path | Permission | Description |
|---|---|---|---|
| PATCH | `/findings/{finding_id}` | `findings:write` | Triage: update `status` (`open`\|`accepted_risk`\|`false_positive`\|`fixed`) and/or `severity` |
| POST | `/reports/{scan_id}/push-defectdojo` | `reports:push` | Push findings into a DefectDojo engagement via its Generic Findings Import API |

```bash
curl -X PATCH http://localhost:8000/findings/{finding_id} \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"status": "false_positive"}'
```

```bash
curl -X POST http://localhost:8000/reports/{scan_id}/push-defectdojo \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"defectdojo_url": "https://defectdojo.internal.bank", "api_key": "...", "engagement_id": 42}'
```
Any field left blank falls back to what's saved under `GET/PUT /integrations/defectdojo`.

---

## Threat Protection

**Important scope note:** this platform has no traffic-ingestion component - there is
no live/runtime API traffic monitoring here, unlike Akto's Threat dashboard which
watches production traffic in real time. What's below is a **scan-results-derived**
view (dashboard rollups and a findings-based "threats" feed), clearly labeled as such
in the UI. See `ROADMAP.md` for what real traffic-based threat detection would require.

### Fetch data

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/dashboard/overview` | `dashboard:read` | Target/scan/finding counts, severity breakdown, top categories |
| GET | `/dashboard/compliance` | `dashboard:read` | Findings grouped by Bangladesh Bank ICT Security Guideline v4.0 (2023) control area |
| GET | `/dashboard/threats` | `dashboard:read` | Open Critical/High findings across every target, newest first |

```bash
curl http://localhost:8000/dashboard/threats -H "Authorization: Bearer $TOKEN"
```
```json
[{"finding_id": "...", "title": "Potential BOLA on GET /users/{id}", "severity": "High",
  "owasp_category": "API1:2023 Broken Object Level Authorization",
  "target_name": "Core Banking API", "endpoint": "GET /users/{id}",
  "scan_id": "...", "discovered_at": "2026-09-07T10:00:00"}]
```

*(There is no "modify data" side to this category - it's read-only rollups over
Security Testing / Test Results data, not a separate system with its own state.)*

---

## DAST (manual testing)

The request repeater - send an ad-hoc request, optionally reusing a target's
configured authentication.

| Method | Path | Permission | Description |
|---|---|---|---|
| POST | `/manual/send` | `manual:run` | Send one request, logged to history |
| GET | `/manual/history` | `manual:run` | List recent manual requests (optionally `?target_id=`) |

```bash
curl -X POST http://localhost:8000/manual/send \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target_id": "...", "method": "GET", "url": "https://api.internal.bank/v1/users/1",
       "use_target_auth": true}'
```

---

## Governance

Settings and the audit trail - not an Akto doc category by name, but the same spirit
as their Audit Logs page.

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/integrations/defectdojo` | `settings:manage` | Read saved DefectDojo defaults |
| PUT | `/integrations/defectdojo` | `settings:manage` | Save DefectDojo URL/API key/engagement ID once |
| GET | `/audit-logs` | `audit_log:read` | Filterable, append-only log of who did what (`?action=`, `?user_email=`, `?resource_type=`, `?limit=`) |

```bash
curl "http://localhost:8000/audit-logs?action=scan.run&limit=50" -H "Authorization: Bearer $TOKEN"
```

Every mutating endpoint above writes one audit log row (see `app/audit.py` and the
`log_action(...)` calls throughout `app/routers/`) - actions are named
`<resource>.<verb>`, e.g. `target.create`, `scan.run`, `finding.update`,
`report.push_defectdojo`, `auth.login`.

---

## A note on accuracy

This file is hand-curated for readability, but every path/method/permission table
above was cross-checked against a live export of `app.openapi()` from this exact
codebase (see the repo's `/docs` route for the same information, always current).
If you change a router, re-export the schema and diff it against this file rather
than editing this file from memory - that's the whole point of keeping both.
