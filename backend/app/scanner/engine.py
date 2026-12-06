import asyncio
from datetime import datetime
from typing import List

import httpx
from sqlalchemy.orm import Session

from ..models import Scan, ScanStatus, Endpoint, Finding, Target
from .modules import MODULE_REGISTRY, SCAN_MODE_PRESETS
from .modules.base import ScanContext, ModuleFinding
from .modules.inventory import InventoryManagementModule
from .modules.bfla import REJECTION_STATUSES
from .target_auth import resolve_auth

# Modules whose heuristics are prone to noise (timing, transient errors,
# environment quirks) get a second confirmation pass before being reported -
# this is the tool's primary false-positive reduction mechanism.
CONFIRM_BEFORE_REPORT = {"bola", "ssrf", "injection", "rate_limiting", "bfla", "mass_assignment"}


async def run_scan(scan_id: str, db_session_factory) -> None:
    db: Session = db_session_factory()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            return

        scan.status = ScanStatus.running
        scan.started_at = datetime.utcnow()
        db.commit()

        target: Target = db.query(Target).filter(Target.id == scan.target_id).first()
        endpoints: List[Endpoint] = db.query(Endpoint).filter(Endpoint.target_id == target.id).all()

        scan_mode = getattr(scan, "scan_mode", "regular") or "regular"
        modules_to_run = scan.modules_enabled or []
        if not modules_to_run:
            modules_to_run = SCAN_MODE_PRESETS.get("regular", [])

        # deep = all modules + confirmation retries to cut false positives
        # all  = all modules, NO confirmation retries = max coverage, more noise
        use_confirmation = (scan_mode == "deep")

        resolved_auth = await resolve_auth(target.auth_config)
        requests_sent = 0

        async with httpx.AsyncClient(timeout=20, verify=False, follow_redirects=False) as client:
            ctx = ScanContext(
                base_url=target.base_url,
                headers=resolved_auth.headers,
                cookies=resolved_auth.cookies,
                query_params=resolved_auth.query_params,
                httpx_auth=resolved_auth.httpx_auth,
                client=client,
            )

            all_findings: List[tuple] = []  # (endpoint, ModuleFinding)

            auth_warning = await _check_auth_health(ctx, endpoints)
            if auth_warning:
                all_findings.append((None, auth_warning))

            for module_key in modules_to_run:
                module = MODULE_REGISTRY.get(module_key)
                if not module:
                    continue

                for endpoint in endpoints:
                    try:
                        results = await module.run(ctx, endpoint)
                        requests_sent += 1
                    except Exception:
                        continue

                    for finding in results:
                        if use_confirmation and module_key in CONFIRM_BEFORE_REPORT:
                            if not await _confirm(module, ctx, endpoint, finding):
                                continue  # dropped as likely false positive (deep mode only)
                        all_findings.append((endpoint, finding))

            # Cross-endpoint / once-per-scan checks below are each gated on their OWN module
            # being selected for THIS scan, exactly like the per-endpoint loop above - a scan
            # that only selected "ssrf" must only ever produce SSRF findings. These are
            # one-time passes (not per-endpoint), so they're run here rather than inside the
            # per-module loop, but selection still has to be respected the same way.
            if "inventory" in modules_to_run:
                # Cross-endpoint inventory check (versioning/shadow duplicates)
                for finding in InventoryManagementModule.find_duplicate_versions(endpoints):
                    all_findings.append((None, finding))

                # Active probe for exposed API docs/spec/operational endpoints (API9) -
                # independent of the imported inventory, since the point is to find what
                # ISN'T in it.
                for finding in await InventoryManagementModule.probe_exposed_docs(ctx):
                    all_findings.append((None, finding))

            if "bola" in modules_to_run or "bfla" in modules_to_run:
                # Harvest real identifiers from GET responses ONCE, shared by both
                # cross-endpoint checks below (BOLA: 8.1; BFLA: verb tampering against a
                # resource confirmed to actually exist, not just the collection's own example).
                bola_module = MODULE_REGISTRY.get("bola")
                bfla_module = MODULE_REGISTRY.get("bfla")
                harvested_ids, harvested_names = (
                    await _harvest_identifiers(ctx, endpoints, bola_module) if bola_module else (set(), set())
                )

                if "bola" in modules_to_run and bola_module:
                    cross_bola = await _cross_endpoint_bola(ctx, endpoints, bola_module, harvested_ids, harvested_names)
                    for finding in cross_bola:
                        all_findings.append((None, finding))

                if "bfla" in modules_to_run and bola_module and bfla_module:
                    cross_bfla = await _cross_endpoint_bfla(ctx, endpoints, bola_module, bfla_module, harvested_ids, harvested_names)
                    for finding in cross_bfla:
                        all_findings.append((None, finding))

            for endpoint, mf in _dedupe(all_findings):
                db.add(Finding(
                    scan_id=scan.id,
                    module=_module_key_for(mf),
                    owasp_category=mf.owasp_category,
                    title=mf.title,
                    severity=mf.severity,
                    cvss_score=mf.cvss_score,
                    endpoint_method=mf.endpoint_method,
                    endpoint_path=mf.endpoint_path,
                    description=mf.description,
                    impact=mf.impact,
                    remediation=mf.remediation,
                    references=mf.references,
                    evidence_request=mf.evidence_request,
                    evidence_response=mf.evidence_response,
                ))

        scan.requests_sent = requests_sent
        scan.status = ScanStatus.completed
        scan.finished_at = datetime.utcnow()
        db.commit()

        # Auto-sync to DefectDojo if enabled
        try:
            from .._auto_sync import auto_sync_defectdojo
            await auto_sync_defectdojo(scan_id, db)
        except Exception:
            pass  # auto-sync failure must never crash the scan result

    except Exception as e:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = ScanStatus.failed
            scan.error_message = _friendly_error(e)
            scan.finished_at = datetime.utcnow()
            db.commit()
    finally:
        db.close()


async def _check_auth_health(ctx: ScanContext, endpoints: List[Endpoint]) -> ModuleFinding | None:
    """Probes a sample of endpoints with the scan's resolved auth before running any module, and
    surfaces an explicit diagnostic if most of them either (a) could not be reached at all - a
    silent network/connectivity failure - or (b) came back 401/403, rather than letting a broken
    config silently produce zero findings with no indication why. Connectivity is checked FIRST
    and takes priority: a target that can't be reached at all isn't "under-authenticated", and the
    two failure modes need different fixes. Capped to a small sample so this stays fast even on
    large inventories."""
    if not endpoints:
        return None

    from .modules.base import ScanModule
    sample = endpoints[:15]
    denied = 0
    probed = 0
    errors = 0
    last_error = ""

    for endpoint in sample:
        url = ScanModule.build_url(ctx.base_url, endpoint.path)
        try:
            resp = await ctx.client.request(
                endpoint.method, url, headers=ctx.headers, cookies=ctx.cookies,
                params=ctx.query_params, auth=ctx.httpx_auth,
            )
            probed += 1
            if resp.status_code in (401, 403):
                denied += 1
        except Exception as e:
            errors += 1
            last_error = f"{type(e).__name__}: {e}"
            continue

    total = len(sample)

    if total and errors / total >= 0.6:
        looks_like_localhost = "127.0.0.1" in (ctx.base_url or "") or "localhost" in (ctx.base_url or "")
        return ModuleFinding(
            title="Scan could not connect to the target for most endpoints",
            severity="Informational",
            owasp_category="Scan Diagnostics",
            description=(
                f"During security assessment, {errors} of {total} sampled requests to {ctx.base_url} "
                f"failed at the network level (connection refused/timed out/DNS failure) rather than "
                f"receiving any HTTP response. Every scan module silently skips a request that fails "
                f"this way, so a broken connection - not a clean target - is very likely why this scan "
                f"found little or nothing. Last error seen: {last_error or 'n/a'}"
            ),
            impact="No module could meaningfully test the target while connectivity is broken; this scan's results should not be treated as a clean bill of health.",
            remediation=(
                ("The target's Base URL uses 'localhost'/'127.0.0.1' - inside the backend's Docker container that "
                 "refers to the container itself, not the target app or your host machine. Use the target "
                 "container's name on the shared Docker network instead (e.g. http://dvapi-nodejs:3000), confirmed "
                 "reachable with: docker exec apisec_backend curl -sv <base_url>. "
                 if looks_like_localhost else
                 "Confirm the Base URL is reachable from the backend container, not just from your browser/host: "
                 "docker exec apisec_backend curl -sv <base_url>. If the target runs in its own Docker Compose "
                 "stack, connect it to apisec's network first: docker network connect <apisec_net> <target_container>. ")
                + "Then re-run the scan."
            ),
            endpoint_method="", endpoint_path="",
            references=[],
        )

    if probed == 0 or denied / probed < 0.6:
        return None

    return ModuleFinding(
        title="Scan likely under-authenticated - most probed endpoints returned 401/403",
        severity="Informational",
        owasp_category="Scan Diagnostics",
        description=(
            f"During security assessment, {denied} of {probed} sampled endpoints returned "
            f"HTTP 401/403 using the authentication configured for this target. When most "
            f"requests are rejected before reaching application logic, most scan modules have "
            f"nothing to compare against and will correctly report zero findings - this is very "
            f"likely why this scan found little or nothing, rather than the target being clean."
        ),
        impact=(
            "Findings from this scan should not be treated as a clean bill of health - the "
            "modules that depend on a successful (200) baseline request (BOLA, mass assignment, "
            "excessive data exposure, injection, SSRF) could not meaningfully run against the "
            "endpoints that were rejected."
        ),
        remediation=(
            "Check the target's Authentication configuration (Targets > select target). For an "
            "app like crAPI/DVAPI, a static bearer token usually isn't available from the Postman "
            "collection alone - use the 'login_flow' auth type instead, pointing it at the login "
            "endpoint. A common misconfiguration: the login response sets the token via a cookie "
            "(extract path 'set-cookie') but the API actually expects it as an 'Authorization: "
            "Bearer ...' header on every other request - set 'Inject as' to 'bearer' in that case "
            "(it does not have to match where the token was extracted from). If the login response "
            "returns the token directly on a response header instead of the JSON body or a cookie, "
            "use extract path 'header:<Name>' (e.g. 'header:Authorization'). Use the Repeater to "
            "send the login request by hand and compare its response against what's configured here."
        ),
        endpoint_method="", endpoint_path="",
        references=[],
    )


async def _confirm(module, ctx: ScanContext, endpoint, original: ModuleFinding) -> bool:
    """Re-run the same module/endpoint once more; only keep the finding if it
    reproduces with the same title, reducing noise from transient errors or
    flaky targets."""
    try:
        repeat_results = await module.run(ctx, endpoint)
    except Exception:
        return False
    return any(r.title == original.title for r in repeat_results)


def _dedupe(pairs):
    seen = set()
    out = []
    for endpoint, mf in pairs:
        key = (mf.title, mf.endpoint_method, mf.endpoint_path)
        if key in seen:
            continue
        seen.add(key)
        out.append((endpoint, mf))
    return out


def _module_key_for(mf: ModuleFinding) -> str:
    if mf.owasp_category == "Scan Diagnostics":
        return "scan_diagnostics"
    for key, module in MODULE_REGISTRY.items():
        if module.owasp_category == mf.owasp_category:
            return key
    return "inventory"


async def _harvest_identifiers(ctx: ScanContext, endpoints: List[Endpoint], bola_module):
    """Crawls GET endpoints once and collects values that look like they could be object
    references, for reuse by BOTH cross-endpoint BOLA and cross-endpoint BFLA (verb
    tampering against a REAL resource rather than only the collection's own captured
    example). Returns (uuid_or_numeric_ids: set, string_names: set) - kept separate so
    callers can match a harvested value's SHAPE to the parameter they're testing (a
    numeric/UUID id field vs. a username/slug field)."""
    import re
    UUID_RE = re.compile(
        r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
        re.IGNORECASE
    )
    ids: set = set()
    names: set = set()

    get_endpoints = [e for e in endpoints if e.method == "GET"][:20]  # cap to avoid scan bloat
    for ep in get_endpoints:
        url = bola_module.build_url(ctx.base_url, ep.path)
        try:
            resp = await ctx.client.request(
                "GET", url, headers=ctx.headers, cookies=ctx.cookies,
                params=ctx.query_params, auth=ctx.httpx_auth,
            )
            if resp.status_code != 200:
                continue
            for uid in UUID_RE.findall(resp.text):
                ids.add(uid)
            try:
                data = resp.json()
                _collect_ids_and_names(data, ids, names)
            except Exception:
                pass
        except Exception:
            continue

    return ids, names


async def _cross_endpoint_bola(ctx: ScanContext, endpoints: List[Endpoint], bola_module,
                                harvested_ids: set, harvested_names: set) -> List[ModuleFinding]:
    """crAPI 8.1: GET /community/posts/recent leaks another user's vehicleId
    in the response body. That UUID can then be used at GET /vehicle/{uuid}/location
    to access a different user's GPS location.

    This is a cross-endpoint BOLA that single-endpoint scanning can never catch,
    because the ID being abused comes from a completely different endpoint's response.

    Strategy: for every id-like path parameter on every other endpoint, replay every
    identifier (and username/slug-shaped value) harvested from elsewhere in the scan;
    a 200 with data means that value was accepted somewhere it was never issued.
    """
    if not bola_module:
        return []

    harvested_ids = set(harvested_ids) | set(harvested_names)
    findings: List[ModuleFinding] = []

    if not harvested_ids:
        return []

    # Pass 2: replay harvested IDs against other endpoints' id-like parameters
    for ep in endpoints:
        if ep.method not in ("GET", "PUT", "PATCH"):
            continue

        path_params = [p for p in (ep.parameters or []) if p.get("in") == "path"]
        id_path_params = [p for p in path_params if bola_module.is_id_like_field(p.get("name", ""))]

        use_trailing_fallback = False
        if not id_path_params:
            id_path_params = [{"name": n} for n in bola_module.extract_placeholder_names(ep.path)]
        if not id_path_params:
            guess = bola_module.guess_trailing_id_param(ep.path)
            if guess:
                id_path_params = [{"name": guess["name"]}]
                use_trailing_fallback = True
        if not id_path_params:
            continue

        for param in id_path_params:
            pname = param.get("name", "id")
            for harvested_id in list(harvested_ids)[:10]:  # cap per endpoint
                test_url = (
                    bola_module.build_url_replacing_last_segment(ctx.base_url, ep.path, harvested_id)
                    if use_trailing_fallback else
                    bola_module.build_url(ctx.base_url, ep.path, {pname: harvested_id})
                )
                # Skip if this looks like the canonical path for this endpoint
                if f"/{harvested_id}" in ep.path:
                    continue
                try:
                    resp = await ctx.client.request(
                        ep.method, test_url, headers=ctx.headers,
                        cookies=ctx.cookies, params=ctx.query_params, auth=ctx.httpx_auth,
                    )
                except Exception:
                    continue

                if resp.status_code == 200 and len(resp.content) > 20:
                    req_ev, resp_ev = bola_module.format_evidence(
                        f"{ep.method} {test_url}\n(ID harvested from a different endpoint's response)", resp
                    )
                    findings.append(ModuleFinding(
                        title=f"Cross-endpoint BOLA: harvested ID '{harvested_id[:8]}...' works on {ep.method} {ep.path}",
                        severity="High",
                        owasp_category="API1:2023 Broken Object Level Authorization",
                        description=(
                            f"During security assessment, we observed that an object ID "
                            f"('{harvested_id[:16]}...') found in another endpoint's response "
                            f"was accepted by {ep.method} {ep.path}, returning HTTP 200 with data. "
                            f"This is consistent with a cross-endpoint BOLA vulnerability where "
                            f"one API endpoint leaks identifiers belonging to other users, which "
                            f"can then be used directly on other endpoints to access those users' "
                            f"resources without authorization. Requires manual verification with "
                            f"two separate user accounts to confirm the ID belongs to a different user."
                        ),
                        impact=(
                            "An attacker can collect object IDs leaked by public or semi-public "
                            "endpoints (e.g. community feeds, search results) and use them to access "
                            "private resources belonging to other users on entirely different endpoints."
                        ),
                        remediation=(
                            "Apply object-level authorization checks on every endpoint that accepts "
                            "an object identifier, verifying the authenticated caller owns or is "
                            "entitled to that specific object. Do not rely on the caller supplying "
                            "only their own IDs — assume every ID in every request was chosen by "
                            "an adversary who harvested it from another endpoint."
                        ),
                        endpoint_method=ep.method, endpoint_path=ep.path,
                        references=["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"],
                        cvss_score="8.1 (High) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
                        evidence_request=req_ev, evidence_response=resp_ev,
                    ))
                    break  # one confirmed finding per endpoint parameter is enough

    return findings


async def _cross_endpoint_bfla(ctx: ScanContext, endpoints: List[Endpoint], bola_module, bfla_module,
                                harvested_ids: set, harvested_names: set) -> List[ModuleFinding]:
    """DVAPI's "Get User" / "Delete User" challenge: GET /api/user/<name> is documented
    read-only, but DELETE /api/user/<name> (and PUT) also work - for ANY username, not
    just the caller's own. bfla.py's per-endpoint check already tries this against the
    endpoint's own literal/example path value; this pass additionally replays every
    identifier harvested from elsewhere in the scan (see _harvest_identifiers), so the
    probe targets resources that are confirmed to actually exist rather than only
    whatever single example the source collection happened to capture - a username like
    "user" that was never actually registered would otherwise make this check a false
    negative even though the underlying authorization gap is real.

    A control request using an obviously-bogus identifier establishes what a correctly
    rejected request looks like, so an endpoint that accepts DELETE/PUT unconditionally
    (for literally any value, not just real ones) is still flagged but not confused with
    one that genuinely enforces no authorization check at all on a real resource.
    """
    if not bola_module or not bfla_module:
        return []

    get_endpoints = [e for e in endpoints if e.method == "GET"]
    if not get_endpoints:
        return []

    candidates = list(set(harvested_ids) | set(harvested_names))[:8]  # cap request volume
    findings: List[ModuleFinding] = []
    seen_endpoints: set = set()  # (method, path) already flagged - one finding each is enough

    for ep in get_endpoints:
        path_params = [p for p in (ep.parameters or []) if p.get("in") == "path"]
        id_params = [p for p in path_params if bola_module.is_id_like_field(p.get("name", ""))]
        use_trailing_fallback = False
        literal_value = None

        if not id_params:
            id_params = [{"name": n} for n in bola_module.extract_placeholder_names(ep.path)]
        if not id_params:
            guess = bola_module.guess_trailing_id_param(ep.path)
            if guess:
                id_params = [{"name": guess["name"]}]
                literal_value = guess["literal_value"]
                use_trailing_fallback = True
        if not id_params:
            continue

        def _build(pname: str, value: str) -> str:
            if use_trailing_fallback:
                return bola_module.build_url_replacing_last_segment(ctx.base_url, ep.path, value)
            return bola_module.build_url(ctx.base_url, ep.path, {pname: value})

        for param in id_params:
            pname = param.get("name", "id")
            probe_values = [v for v in ([literal_value] if literal_value else []) + candidates if v]
            if not probe_values:
                continue

            control_value = "zzz-definitely-nonexistent-probe-zzz9q7"
            control_url = _build(pname, control_value)

            for probe_method in ("DELETE", "PUT"):
                if (probe_method, ep.path) in seen_endpoints:
                    continue
                try:
                    control_resp = await ctx.client.request(
                        probe_method, control_url, headers=ctx.headers, cookies=ctx.cookies,
                        params=ctx.query_params, auth=ctx.httpx_auth,
                    )
                except Exception:
                    control_resp = None

                for probe_value in probe_values[:6]:
                    if probe_value == control_value:
                        continue
                    test_url = _build(pname, probe_value)
                    try:
                        resp = await ctx.client.request(
                            probe_method, test_url, headers=ctx.headers, cookies=ctx.cookies,
                            params=ctx.query_params, auth=ctx.httpx_auth,
                        )
                    except Exception:
                        continue

                    accepted = resp.status_code not in REJECTION_STATUSES
                    if not accepted:
                        continue

                    if control_resp is not None and control_resp.status_code not in REJECTION_STATUSES:
                        note = (
                            f"Note: a control request using an obviously invalid identifier "
                            f"('{control_value}') was ALSO accepted (HTTP {control_resp.status_code}) - "
                            f"this endpoint appears to accept {probe_method} for any value, not only "
                            f"real identifiers, which is still a missing authorization check but is "
                            f"worth confirming isn't simply a 404-vs-200-for-everything quirk."
                        )
                    else:
                        note = (
                            f"'{probe_value}' was not the credential's own identifier and was not "
                            f"present on this endpoint's own imported example - it was harvested from "
                            f"a different endpoint's response during this scan (or is this endpoint's "
                            f"own example value) and reused here. A control request using an obviously "
                            f"invalid identifier was correctly rejected (HTTP "
                            f"{control_resp.status_code if control_resp else 'n/a'}), confirming this "
                            f"endpoint does distinguish real identifiers from invalid ones - and still "
                            f"accepted this {'real' if probe_value != literal_value else "endpoint's own captured example"} one via an undocumented method."
                        )

                    req_ev, resp_ev = bola_module.format_evidence(f"{probe_method} {test_url}", resp)
                    findings.append(bfla_module.build_verb_tampering_finding(ep, probe_method, test_url, req_ev, resp_ev, note))
                    seen_endpoints.add((probe_method, ep.path))
                    break  # one confirmed probe per (endpoint, method) is enough

    return findings


_IDENTITY_KEY_HINTS = ("username", "user_name", "handle", "slug", "nickname")


def _collect_ids_and_names(obj, ids_out: set, names_out: set, depth: int = 0):
    """Recursively collects:
    - small integer values from keys that look like database IDs (not timestamps,
      not large numbers) -> ids_out
    - plain string values from keys that look like a human-chosen identifier
      (username/handle/slug) -> names_out, since a BOLA/BFLA probe needs a
      plausible real STRING for these, not a number or UUID
    """
    if depth > 5:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = k.lower()
            if isinstance(v, int) and 1 <= v <= 99999 and "id" in kl:
                ids_out.add(str(v))
            elif isinstance(v, str) and any(h in kl for h in _IDENTITY_KEY_HINTS) and 1 <= len(v) <= 64 and "\n" not in v:
                names_out.add(v)
            else:
                _collect_ids_and_names(v, ids_out, names_out, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:20]:
            _collect_ids_and_names(item, ids_out, names_out, depth + 1)


def _friendly_error(exc: Exception) -> str:
    """Convert low-level network/OS exceptions into human-readable messages."""
    msg = str(exc)
    if "Errno -2" in msg or "Name or service not known" in msg or "nodename nor servname" in msg:
        return (
            "Connection failed — hostname could not be resolved. "
            "If using a Docker container name (e.g. crapi-web), run: "
            "docker network connect docker_default apisec_backend — then retry."
        )
    if "Connection refused" in msg or "Errno 111" in msg:
        return "Connection refused — check that the target service is running and the port is correct."
    if "timed out" in msg.lower() or "Errno 110" in msg:
        return "Connection timed out — check network connectivity between the scanner and the target."
    if "SSL" in msg or "certificate" in msg.lower():
        return f"TLS/SSL error: {msg}"
    if "All connection attempts failed" in msg:
        return msg
    return msg
