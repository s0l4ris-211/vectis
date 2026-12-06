# Roadmap / Not Yet Built

This file lists things that were discussed or are natural next steps, but are **not** in the current codebase. Listed here explicitly so nothing gets assumed to already work.

## Inspired by Akto (referenced as the most feature-complete prior art, now a paid product)

- **Traffic-based endpoint discovery, and real live threat detection.** Right now the inventory only grows via spec import (OpenAPI/Postman) or manual entry, and the Threats view is a proxy built from scan findings, not live traffic. Akto's core differentiator on both fronts is passively watching real traffic (a mirrored port, a sidecar, or a reverse-proxy tap) so undocumented/shadow endpoints and in-progress attacks show up automatically. Adding this would mean a traffic-ingestion component (e.g. consuming an nginx/Envoy access log or a mirrored TCP stream) that normalizes requests into the same `Endpoint` table the importer already populates, plus a streaming anomaly-detection layer for the Threats view - the scan engine and modules would work unchanged since they operate on `Endpoint` records regardless of source.
- **Automated sensitive-data classification.** The current `excessive_data_exposure` module flags a fixed list of sensitive-looking field *names* (password, token, ssn, etc.). A more thorough version would inspect field *values* against patterns (card numbers, NID numbers, phone numbers) and flag exposure even when the field name itself looks innocuous (e.g. a field called `data` containing a card number).
- **Reusable test-case templates / a test-case library beyond module-level suites.** Test Suites (built) let you save a named set of the built-in OWASP *modules* - what's still missing is a way to save a specific custom request+assertion (e.g. "call POST /transfer with an amount above X and expect a 403") as its own reusable check, closer to how Akto/Postman let you build a business-logic-specific regression suite beyond the built-in categories.
- **API risk scoring / prioritization dashboard.** The Dashboard (built) shows raw counts by severity/category; it doesn't yet roll findings up into a single risk score per endpoint or per target.

## Also worth considering later

- **JWT weak-secret brute forcing** ✅ *now implemented* — brute-forces common weak HMAC secrets against a real captured token.
- **JWT `alg:none` forgery** ✅ *now implemented* — rewrites a token header to claim no signature and tests whether it is still accepted.
- **JWT `kid` header path-traversal / injection.** A known but implementation-specific JWT attack (pointing the `kid` header at a predictable local file to use as the HMAC secret) — lower generalizability than `alg:none`, left out for now.
- **Rate-limit bypass via API version downgrade** — crAPI Ch3: the `/v2` OTP endpoint has no attempt limit while `/v3` does. Our `rate_limiting` module sends 20 burst requests to the documented endpoint but doesn't discover whether an *older version of the same path* has weaker limits. Requires cross-version endpoint comparison logic not yet built.
- **Endpoint-specific business-logic DoS** — crAPI's "contact mechanic" `number_of_repeats` field. Inherently endpoint-specific; no generic DAST module can detect it. Appropriate fix: custom Test Suite case once per-request custom assertions exist (see above).
- **BOLA via GUID enumeration with a live collaborator** — our module now probes both integer and well-known GUID seeds. Confirming *ownership* of a returned GUID object (i.e. proving the response belongs to a different user) requires a second test account whose object IDs we know, which can only be set up via the scan auth config — not automated from a single-account scan.

- **AD/LDAP login** for the tool itself (see README's integration list) - RBAC and custom roles are now built (`app/rbac.py`), but user *accounts* are still only local email/password (`User` model, `/auth/login`); an org that wants centralized identity would still need this.
- **A real migration tool (Alembic).** The additive schema-sync (`app/schema_sync.py`) added on top of `create_all()` handles new columns automatically, but it's a stopgap - it can't rename/drop/retype a column or backfill data, which a real migration tool handles properly.
- **Scheduled/recurring scans** (e.g. nightly `regular` scans per target) - currently every scan is triggered manually from the UI (or via bulk scan across several targets at once, but still on-demand).
- **OAuth2 Authorization Code flow.** Only Client Credentials is implemented (the common service-to-service grant); Authorization Code (with a redirect/consent step) would need a browser-interactive component this backend doesn't have.
- **Multi-tenant / per-team target isolation**, if multiple teams within EBL end up sharing one deployment.
- **WebSocket or SSE for live scan progress** instead of the frontend's current 4-second polling.
- **Out-of-band SSRF confirmation.** The SSRF module currently flags *acceptance* of an internal-looking URL as a signal, but explicitly cannot confirm the backend actually made the outbound call without an out-of-band collaborator server you control - wiring in a simple internal collaborator (even just a netcat listener you point the payloads at) would turn this from "possible" to "confirmed" findings.
