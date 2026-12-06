import json
import re
from typing import List
from .base import ScanModule, ScanContext, ModuleFinding


class BolaModule(ScanModule):
    key = "bola"
    name = "Broken Object Level Authorization"
    owasp_category = "API1:2023 Broken Object Level Authorization"

    # Probe with multiple ID shapes to cover:
    # - Integer-keyed APIs (most SQL-backed REST APIs): try 1, 2
    # - UUID/GUID-keyed APIs (like crAPI's vehicle_id): try well-known GUIDs
    #   because swapping "1" → "2" gets a 404, not a 200, against a GUID column
    PROBE_IDS = [
        "2",
        "1",
        "00000000-0000-0000-0000-000000000001",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
    ]
    # Fields that identify an object by a human-chosen STRING rather than a numeric/UUID
    # key (usernames, slugs, handles) - PROBE_IDS's numbers/GUIDs are meaningless against
    # these, so try plausible real-looking values instead.
    STRING_ID_HINTS = ("username", "slug", "handle")
    STRING_PROBE_VALUES = ["admin", "administrator", "root", "test", "support", "moderator"]
    # Clearly-bogus control values, one per probe "shape", used to establish what a
    # confirmed not-found/no-access response looks like for THIS endpoint before trusting
    # a 200 response as a real BOLA hit (see _confirm_bola).
    CONTROL_NUMERIC = "999999999"
    CONTROL_UUID = "99999999-9999-9999-9999-999999999999"
    CONTROL_STRING = "zzz-definitely-nonexistent-probe-zzz9q7"

    def _probe_values_for(self, field_name: str) -> List[str]:
        if any(h in (field_name or "").lower() for h in self.STRING_ID_HINTS):
            return self.STRING_PROBE_VALUES
        return self.PROBE_IDS

    def _control_value_for(self, field_name: str) -> str:
        if any(h in (field_name or "").lower() for h in self.STRING_ID_HINTS):
            return self.CONTROL_STRING
        return self.CONTROL_UUID

    _ERROR_BODY_MARKERS = (
        '"status":"error"', '"status": "error"', '"success":false', '"success": false',
        '"ok":false', '"ok": false', 'not found', 'notfound', 'invalid', 'unauthoriz',
        'forbidden', 'does not exist', "doesn\'t exist", 'no such', 'error finding',
        '"error"', 'bad request', 'access denied',
        # some APIs signal "nothing here" not with an error envelope but with an explicit
        # null payload under a 200 (DVAPI's GET /api/user/<name> does exactly this for an
        # unknown username: {"status":"success","user":null})
        '"user":null', '"user": null', '"data":null', '"data": null',
        '"result":null', '"result": null',
    )

    @classmethod
    def _looks_like_error_body(cls, text: str) -> bool:
        t = (text or "").lower()
        return any(m in t for m in cls._ERROR_BODY_MARKERS)

    @classmethod
    def _confirm_bola(cls, probe_resp, control_resp) -> "tuple[bool, str]":
        """Compares a probe response against a control response fetched with an
        obviously-bogus identifier, so a 200 response isn't trusted as a real BOLA hit
        just because the endpoint happens to return 200 for everything (common with APIs
        that signal failure via a JSON envelope rather than the HTTP status, as DVAPI's
        getNote does). Returns (confirmed, note) - note explains the comparison made, for
        the finding's evidence.
        """
        if control_resp is None:
            return True, (
                "Could not fetch a control response (using an obviously invalid identifier) to "
                "compare against, so this is based on the single 200 OK response alone - please "
                "verify manually."
            )
        if probe_resp.status_code != control_resp.status_code:
            return True, (
                f"A control request using an obviously invalid identifier returned HTTP "
                f"{control_resp.status_code}, while this identifier returned HTTP "
                f"{probe_resp.status_code} with data - the server distinguishes real "
                f"identifiers from invalid ones, and this one was accepted."
            )
        control_is_error = cls._looks_like_error_body(control_resp.text)
        probe_is_error = cls._looks_like_error_body(probe_resp.text)
        if probe_is_error:
            return False, ""
        if control_is_error and not probe_is_error:
            return True, (
                f"Both requests returned HTTP {probe_resp.status_code}, but the control "
                f"(invalid identifier) response reads as an error/not-found message while this "
                f"response does not - this identifier returned real object data."
            )
        if abs(len(probe_resp.content) - len(control_resp.content)) >= 10 or probe_resp.text != control_resp.text:
            return True, (
                f"Both requests returned HTTP {probe_resp.status_code}, and neither body reads as "
                f"an explicit error, but the response for this identifier differs meaningfully from "
                f"the control (invalid-identifier) response, consistent with real object data being "
                f"returned."
            )
        return False, ""  # near-identical 200 bodies for both -> endpoint likely 200s unconditionally

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        findings += await self._check_path_ids(ctx, endpoint)
        findings += await self._check_query_ids(ctx, endpoint)
        findings += await self._check_body_ids(ctx, endpoint)
        return findings

    async def _check_path_ids(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        path_params = [p for p in (endpoint.parameters or []) if p.get("in") == "path"]
        id_params = [p for p in path_params if self.is_id_like_field(p.get("name") or "")]

        if not id_params:
            for name in self.extract_placeholder_names(endpoint.path):
                id_params.append({"name": name, "in": "path"})

        guessed_literal = None
        use_trailing_fallback = False
        if not id_params:
            # No formal {placeholder} at all - the source collection may have hard-coded an
            # example value in the path instead of parameterizing it (e.g. Postman capturing
            # "/api/user/user" from a real "/api/user/:username" call). Fall back to treating
            # the trailing segment as the identifier being tested, when it looks like one.
            guess = self.guess_trailing_id_param(endpoint.path)
            if guess:
                id_params = [{"name": guess["name"]}]
                guessed_literal = guess["literal_value"]
                use_trailing_fallback = True

        if not id_params:
            return findings

        def _build(pname: str, value: str) -> str:
            if use_trailing_fallback:
                return self.build_url_replacing_last_segment(ctx.base_url, endpoint.path, value)
            return self.build_url(ctx.base_url, endpoint.path, {pname: value})

        for param in id_params:
            pname = param.get("name")
            if not pname:
                continue

            control_value = self._control_value_for(pname)
            control_url = _build(pname, control_value)
            try:
                control_resp = await ctx.client.request(
                    endpoint.method, control_url, headers=ctx.headers,
                    cookies=ctx.cookies, params=ctx.query_params, auth=ctx.httpx_auth,
                )
            except Exception:
                control_resp = None

            probe_values = self._probe_values_for(pname)
            if guessed_literal and guessed_literal not in probe_values:
                probe_values = [guessed_literal] + list(probe_values)  # also re-try the collection's own example value

            for probe_id in probe_values:
                if probe_id == control_value:
                    continue
                tampered_url = _build(pname, probe_id)
                try:
                    resp = await ctx.client.request(
                        endpoint.method, tampered_url, headers=ctx.headers,
                        cookies=ctx.cookies, params=ctx.query_params, auth=ctx.httpx_auth,
                    )
                except Exception:
                    continue

                if resp.status_code == 200 and len(resp.content) > 0:
                    confirmed, note = self._confirm_bola(resp, control_resp)
                    if not confirmed:
                        continue
                    req_ev, resp_ev = self.format_evidence(f"{endpoint.method} {tampered_url}", resp)
                    findings.append(self._finding(endpoint, f"path parameter '{pname}'", probe_id, req_ev, resp_ev, note))
                    break  # one confirmed probe per param is enough

        return findings

    async def _check_query_ids(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        """Covers crAPI's mechanic_report challenge (GET /mechanic_report?report_id=15) and
        username-keyed lookups like DVAPI's GET /api/getNote?username=... - an id-like value
        in a query param rather than a path segment."""
        findings: List[ModuleFinding] = []
        query_params = [p for p in (endpoint.parameters or []) if p.get("in") == "query"]
        id_params = [p for p in query_params if self.is_id_like_field(p.get("name") or "")]
        if not id_params:
            return findings

        url = self.build_url(ctx.base_url, endpoint.path)
        for param in id_params:
            pname = param.get("name")

            control_value = self._control_value_for(pname)
            qc = dict(ctx.query_params)
            qc[pname] = control_value
            try:
                control_resp = await ctx.client.request(
                    endpoint.method, url, headers=ctx.headers, cookies=ctx.cookies,
                    params=qc, auth=ctx.httpx_auth,
                )
            except Exception:
                control_resp = None

            probe_values = self._probe_values_for(pname)
            # String-shaped fields (username/slug/handle) get their full candidate list; purely
            # numeric/UUID fields keep the narrower cap to limit request volume.
            if probe_values is self.PROBE_IDS:
                probe_values = probe_values[:2]

            for probe_id in probe_values:
                if probe_id == control_value:
                    continue
                q = dict(ctx.query_params)
                q[pname] = probe_id
                try:
                    resp = await ctx.client.request(
                        endpoint.method, url, headers=ctx.headers,
                        cookies=ctx.cookies, params=q, auth=ctx.httpx_auth,
                    )
                except Exception:
                    continue
                if resp.status_code == 200 and len(resp.content) > 0:
                    confirmed, note = self._confirm_bola(resp, control_resp)
                    if not confirmed:
                        continue
                    req_ev, resp_ev = self.format_evidence(f"{endpoint.method} {url}?{pname}={probe_id}", resp)
                    findings.append(self._finding(endpoint, f"query parameter '{pname}'", probe_id, req_ev, resp_ev, note))
                    break
        return findings

    async def _check_body_ids(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        """Covers crAPI's vehicle location challenge:
        PUT /vehicle/location with {'vehicle_id': <guid>} in the body."""
        findings: List[ModuleFinding] = []
        if endpoint.method not in ("POST", "PUT", "PATCH"):
            return findings

        base_body = self.build_sample_body(endpoint.request_body_schema)
        id_fields = [name for name in base_body.keys() if self.is_id_like_field(name)]
        if not id_fields:
            return findings

        url = self.build_url(ctx.base_url, endpoint.path)
        headers = dict(ctx.headers)
        headers["Content-Type"] = "application/json"

        for field_name in id_fields:
            original = base_body[field_name]

            control_value = self._control_value_for(field_name)
            control_body = dict(base_body)
            control_body[field_name] = control_value
            try:
                control_resp = await ctx.client.request(
                    endpoint.method, url, headers=headers, cookies=ctx.cookies,
                    params=ctx.query_params, auth=ctx.httpx_auth, content=json.dumps(control_body),
                )
            except Exception:
                control_resp = None

            for probe_id in self._probe_values_for(field_name):
                if probe_id in (original, control_value):
                    continue
                tampered_body = dict(base_body)
                tampered_body[field_name] = probe_id
                try:
                    resp = await ctx.client.request(
                        endpoint.method, url, headers=headers, cookies=ctx.cookies,
                        params=ctx.query_params, auth=ctx.httpx_auth, content=json.dumps(tampered_body),
                    )
                except Exception:
                    continue
                if resp.status_code == 200 and len(resp.content) > 0:
                    confirmed, note = self._confirm_bola(resp, control_resp)
                    if not confirmed:
                        continue
                    req_ev, resp_ev = self.format_evidence(
                        f"{endpoint.method} {url}\nBody: {json.dumps(tampered_body)}", resp
                    )
                    findings.append(self._finding(endpoint, f"body field '{field_name}'", probe_id, req_ev, resp_ev, note))
                    break
        return findings

    def _finding(self, endpoint, location: str, tampered_value: str, req_ev: str, resp_ev: str, note: str = "") -> ModuleFinding:
        confidence_sentence = (
            f" {note}" if note else
            " A control request using an obviously invalid identifier for the same field "
            "returned a clearly different (error/not-found) response, confirming the server "
            "distinguishes valid identifiers from invalid ones."
        )
        return ModuleFinding(
            title=f"Potential BOLA on {endpoint.method} {endpoint.path} ({location})",
            severity="High",
            owasp_category=self.owasp_category,
            description=(
                f"During security assessment, we observed that the endpoint "
                f"{endpoint.method} {endpoint.path} returned an HTTP 200 response with "
                f"object data when {location} was changed to an arbitrary value "
                f"({tampered_value}) not necessarily belonging to the authenticated caller."
                f"{confidence_sentence}"
            ),
            impact=(
                "An authenticated attacker may be able to enumerate the identifier space "
                "and access, modify, or delete objects belonging to other users."
            ),
            remediation=(
                "Enforce object-level authorization checks on the server side for every "
                "request that references an object identifier — whether in the URL path, "
                "query string, or request body — verifying the caller owns or is entitled "
                "to access that specific object."
            ),
            endpoint_method=endpoint.method,
            endpoint_path=endpoint.path,
            references=["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"],
            cvss_score="8.1 (High) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
            evidence_request=req_ev,
            evidence_response=resp_ev,
        )
