import json
from typing import List
from .base import ScanModule, ScanContext, ModuleFinding

INJECTED_PRIVILEGED_FIELDS = {
    "isAdmin": True,
    "is_admin": True,
    "role": "admin",
    "roleId": 1,
    "verified": True,
    "balance": 999999,
    "score": 999999,
    "points": 999999,
    "credits": 999999,
    "level": 999,
    "rank": 1,
    "premium": True,
    "isPremium": True,
    "subscriptionTier": "enterprise",
    "accountType": "admin",
    "permissions": ["admin"],
    "status": "approved",
}

# Numeric fields whose names suggest a value the server should validate
# but may not - crAPI's Ch8/9: sending amount=-1000 on an order/refund
# endpoint results in a credit instead of a charge.
AMOUNT_FIELD_HINTS = ("amount", "price", "quantity", "total", "credit", "debit", "cost", "fee")
NEGATIVE_PROBE = -1000


class MassAssignmentModule(ScanModule):
    key = "mass_assignment"
    name = "Mass Assignment"
    owasp_category = "API3:2023 Broken Object Property Level Authorization"

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        if endpoint.method not in ("POST", "PUT", "PATCH"):
            return findings

        base_body = self.build_sample_body(endpoint.request_body_schema)
        findings += await self._check_privileged_fields(ctx, endpoint, base_body)
        findings += await self._check_negative_amounts(ctx, endpoint, base_body)
        return findings

    async def _check_privileged_fields(self, ctx: ScanContext, endpoint, base_body: dict) -> List[ModuleFinding]:
        """Injects well-known privileged fields that should not be
        client-writable and checks whether they're reflected back."""
        tampered_body = dict(base_body)
        tampered_body.update(INJECTED_PRIVILEGED_FIELDS)

        url = self.build_url(ctx.base_url, endpoint.path)
        headers = dict(ctx.headers)
        headers["Content-Type"] = "application/json"

        try:
            resp = await ctx.client.request(
                endpoint.method, url, headers=headers, cookies=ctx.cookies,
                params=ctx.query_params, auth=ctx.httpx_auth, content=json.dumps(tampered_body),
            )
        except Exception:
            return []

        if resp.status_code not in (200, 201):
            return []

        reflected = []
        try:
            resp_json = resp.json()
            if isinstance(resp_json, dict):
                for k in INJECTED_PRIVILEGED_FIELDS:
                    if k in resp_json and resp_json[k] == INJECTED_PRIVILEGED_FIELDS[k]:
                        reflected.append(k)
        except Exception:
            pass

        req_ev, resp_ev = self.format_evidence(f"{endpoint.method} {url}\nBody: {json.dumps(tampered_body)}", resp)
        injected_names = ", ".join(sorted(INJECTED_PRIVILEGED_FIELDS))

        if reflected:
            return [ModuleFinding(
                title=f"Mass assignment confirmed on {endpoint.method} {endpoint.path}",
                severity="High",
                owasp_category=self.owasp_category,
                description=(
                    f"During security assessment, we observed that {endpoint.method} {endpoint.path} "
                    f"accepted a request body containing unexpected privileged field(s) not part of "
                    f"the documented schema, and echoed them back as accepted: {', '.join(reflected)}."
                ),
                impact="An attacker may be able to escalate privileges or modify fields such as role, verification status, or balance.",
                remediation="Use an explicit allow-list/DTO for each write operation; reject or ignore unrecognized body properties.",
                endpoint_method=endpoint.method,
                endpoint_path=endpoint.path,
                references=["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"],
                cvss_score="7.5 (High) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
                evidence_request=req_ev,
                evidence_response=resp_ev,
            )]

        # Not echoed back doesn't mean not stored: plenty of write endpoints (DVAPI's own
        # /api/register responds with just {"status":"success"}, no object echo at all) accept
        # extra fields silently and apply them server-side without ever reflecting them in THIS
        # response. Rather than silently reporting nothing, flag it for manual confirmation
        # (e.g. re-read the created/updated object via a separate GET) instead of assuming safety.
        return [ModuleFinding(
            title=f"Unrecognized privileged fields accepted without confirmation on {endpoint.method} {endpoint.path}",
            severity="Medium",
            owasp_category=self.owasp_category,
            description=(
                f"During security assessment, {endpoint.method} {endpoint.path} returned HTTP "
                f"{resp.status_code} (accepted) for a request body containing extra, undocumented "
                f"privileged field(s) ({injected_names}), but the response did not echo any object "
                f"back to confirm whether they actually took effect server-side."
            ),
            impact=(
                "Could not automatically confirm from this response alone whether the extra fields "
                "were stored. If the server silently applies them (common for endpoints that don't "
                "echo the created/updated object, e.g. registration endpoints), this is a real "
                "privilege-escalation or data-integrity issue."
            ),
            remediation=(
                "Manually verify by re-reading the created/updated object through a separate "
                "endpoint (e.g. GET the user/profile) after sending this request, to check whether "
                "any of the injected fields took effect. Regardless of the outcome, use an explicit "
                "allow-list/DTO for each write operation so unrecognized properties are rejected."
            ),
            endpoint_method=endpoint.method,
            endpoint_path=endpoint.path,
            references=["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"],
            evidence_request=req_ev,
            evidence_response=resp_ev,
        )]

    async def _check_negative_amounts(self, ctx: ScanContext, endpoint, base_body: dict) -> List[ModuleFinding]:
        """Covers crAPI's Challenge 8/9: sending a negative amount value
        (e.g. amount=-1000) on an order/payment/refund endpoint to turn a
        charge into a credit. Specifically checks numeric fields whose names
        suggest a monetary or quantity value that the server should validate
        is positive before processing."""
        findings: List[ModuleFinding] = []
        amount_fields = [
            name for name, val in base_body.items()
            if any(hint in name.lower() for hint in AMOUNT_FIELD_HINTS)
            and isinstance(val, (int, float))
        ]
        if not amount_fields:
            return findings

        url = self.build_url(ctx.base_url, endpoint.path)
        headers = dict(ctx.headers)
        headers["Content-Type"] = "application/json"

        for field_name in amount_fields:
            tampered_body = dict(base_body)
            tampered_body[field_name] = NEGATIVE_PROBE

            try:
                resp = await ctx.client.request(
                    endpoint.method, url, headers=headers, cookies=ctx.cookies,
                    params=ctx.query_params, auth=ctx.httpx_auth, content=json.dumps(tampered_body),
                )
            except Exception:
                continue

            if resp.status_code in (200, 201):
                req_ev, resp_ev = self.format_evidence(
                    f"{endpoint.method} {url}\nBody: {json.dumps(tampered_body)}", resp
                )
                findings.append(ModuleFinding(
                    title=f"Negative value accepted for '{field_name}' on {endpoint.method} {endpoint.path}",
                    severity="High",
                    owasp_category=self.owasp_category,
                    description=(
                        f"During security assessment, we observed that {endpoint.method} {endpoint.path} "
                        f"returned HTTP {resp.status_code} when the '{field_name}' field was set to "
                        f"{NEGATIVE_PROBE}, a negative value that the server should reject before "
                        f"processing a financial or quantity transaction. This pattern allows an "
                        f"attacker to turn a charge into a credit or receive unintended goods/funds."
                    ),
                    impact=(
                        "An attacker can manipulate transaction amounts to receive refunds or credits "
                        "without spending funds, or cause business logic errors in payment or inventory systems."
                    ),
                    remediation=(
                        "Validate all numeric business-logic fields server-side: enforce non-negative "
                        "values for amounts, quantities, and prices, and verify the result against "
                        "the user's actual entitlement before committing the transaction."
                    ),
                    endpoint_method=endpoint.method,
                    endpoint_path=endpoint.path,
                    references=["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"],
                    cvss_score="7.5 (High) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
                    evidence_request=req_ev,
                    evidence_response=resp_ev,
                ))
        return findings


# ── Business-logic DoS detection ─────────────────────────────────────────────
# crAPI Ch6/8.3: POST /workshop/api/merchant/contact_mechanic accepts
# repeat_request_if_failed:true + number_of_repeats:10000 in the request body.
# Setting these to large values causes the server to loop internally → Layer 7 DoS.
# We detect this by:
# 1. Looking for body fields whose names suggest "repeat" or "retry" semantics
# 2. Sending a probing value (number_of_repeats=100, repeat=true) that is
#    large enough to be suspicious but small enough not to actually DoS the target
# 3. Flagging a 5xx or unusually long response as a candidate for manual verification.

DOS_REPEAT_HINTS = ("repeat", "retry", "number_of_repeat", "num_repeat",
                    "retries", "retry_count", "loop", "times", "iterations",
                    "count", "attempts", "number_of_attempts")
DOS_BOOL_HINTS   = ("repeat_request_if_failed", "should_retry", "retry_on_fail",
                    "repeat_on_error", "auto_retry")
DOS_PROBE_COUNT  = 50   # Large enough to be detectable but not a real DoS


class BusinessLogicDoSModule(ScanModule):
    key = "business_logic_dos"
    name = "Business Logic DoS (Repeat/Retry Fields)"
    owasp_category = "API4:2023 Unrestricted Resource Consumption"

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        if endpoint.method not in ("POST", "PUT", "PATCH"):
            return findings

        base_body = self.build_sample_body(endpoint.request_body_schema)
        if not base_body:
            return findings

        # Look for repeat-count-like numeric fields
        repeat_count_fields = [
            name for name in base_body
            if any(hint in name.lower() for hint in DOS_REPEAT_HINTS)
        ]
        # Look for boolean "should retry" fields
        bool_retry_fields = [
            name for name in base_body
            if any(hint in name.lower() for hint in DOS_BOOL_HINTS)
        ]

        if not repeat_count_fields and not bool_retry_fields:
            return findings

        url = self.build_url(ctx.base_url, endpoint.path)
        headers = dict(ctx.headers)
        headers["Content-Type"] = "application/json"

        import json as _json, time as _time

        tampered = dict(base_body)
        for f in repeat_count_fields:
            tampered[f] = DOS_PROBE_COUNT
        for f in bool_retry_fields:
            tampered[f] = True

        t0 = _time.monotonic()
        try:
            resp = await ctx.client.request(
                endpoint.method, url, headers=headers, cookies=ctx.cookies,
                params=ctx.query_params, auth=ctx.httpx_auth,
                content=_json.dumps(tampered),
            )
        except Exception:
            return findings
        elapsed_ms = int((_time.monotonic() - t0) * 1000)

        is_server_error = resp.status_code >= 500
        is_slow = elapsed_ms > 5000  # > 5 seconds = suspicious

        if is_server_error or is_slow:
            req_ev, resp_ev = self.format_evidence(
                f"{endpoint.method} {url}\nBody: {_json.dumps(tampered)}", resp
            )
            findings.append(ModuleFinding(
                title=f"Potential business-logic DoS via repeat/retry fields on {endpoint.method} {endpoint.path}",
                severity="High",
                owasp_category=self.owasp_category,
                description=(
                    f"During security assessment, we observed that {endpoint.method} {endpoint.path} "
                    f"has request body field(s) that suggest server-side repeat/retry semantics "
                    f"({', '.join(repeat_count_fields + bool_retry_fields)}). "
                    f"Setting these to large/truthy values ({DOS_PROBE_COUNT}) resulted in "
                    f"{'an HTTP ' + str(resp.status_code) + ' error' if is_server_error else 'an unusually slow response (' + str(elapsed_ms) + 'ms)'}. "
                    f"This pattern can be exploited to cause the server to loop internally, "
                    f"consuming CPU/memory until service is unavailable (Layer 7 DoS)."
                ),
                impact=(
                    "An authenticated attacker can trigger a Layer 7 DoS by sending a single "
                    "request with a large repeat count, causing the server to loop internally "
                    "until it exhausts resources or times out."
                ),
                remediation=(
                    "Validate and hard-cap all 'repeat', 'retry', or 'count' style body fields "
                    "server-side (e.g. max 3 retries). Never allow client-supplied values to "
                    "control the number of server-side operations without an explicit ceiling. "
                    "Requires manual verification to confirm actual DoS impact."
                ),
                endpoint_method=endpoint.method, endpoint_path=endpoint.path,
                references=["https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"],
                cvss_score="7.5 (High) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H",
                evidence_request=req_ev, evidence_response=resp_ev,
            ))
        return findings
