from typing import List
from .base import ScanModule, ScanContext, ModuleFinding

# HTTP methods that are commonly under-protected relative to GET on the same path
ADMIN_PATH_HINTS = ("admin", "internal", "management", "debug", "actuator", "manage")
PRIVILEGED_METHODS = ("DELETE", "PUT", "PATCH", "POST")


# Status codes that count as "the server correctly rejected this" - anything else on a
# privileged-method probe is treated as "accepted". 501 (Not Implemented) and 406/415 are
# included because an unrouted method commonly surfaces as one of these rather than a 404/405.
REJECTION_STATUSES = (400, 401, 403, 404, 405, 406, 415, 422, 428, 429, 501)


class BflaModule(ScanModule):
    key = "bfla"
    name = "Broken Function Level Authorization"
    owasp_category = "API5:2023 Broken Function Level Authorization"

    @classmethod
    def build_verb_tampering_finding(cls, endpoint, probe_method: str, tampered_url: str,
                                      req_ev: str, resp_ev: str, note: str = "") -> ModuleFinding:
        extra = f" {note}" if note else ""
        return ModuleFinding(
            title=f"Undocumented privileged method accepted: {probe_method} {endpoint.path}",
            severity="High",
            owasp_category=cls.owasp_category,
            description=(
                f"During security assessment, we observed that {endpoint.path}, documented "
                f"only as {endpoint.method}, also accepted an undocumented {probe_method} "
                f"request and returned a response indicating it was processed, instead of a "
                f"401/403/404/405 rejection.{extra}"
            ),
            impact="An attacker may invoke privileged operations (e.g. deletion, modification) on a resource via a method that lacks the intended authorization checks.",
            remediation="Ensure authorization middleware is applied per-route and per-method, not only for the documented/expected verb, and reject unsupported methods explicitly.",
            endpoint_method=probe_method,
            endpoint_path=endpoint.path,
            references=["https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"],
            cvss_score="7.7 (High) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
            evidence_request=req_ev,
            evidence_response=resp_ev,
        )

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        url = self.build_url(ctx.base_url, endpoint.path)

        # 1) Method tampering: if this endpoint is documented as GET-only,
        # probe whether privileged methods are unexpectedly allowed.
        # (The more thorough check - reusing a REAL identifier harvested from elsewhere so
        # a resource that genuinely exists is targeted, e.g. DVAPI's DELETE /api/user/<name>
        # - runs once per scan in engine.py's cross-endpoint BFLA pass; this per-endpoint
        # check still runs on the endpoint's own literal/example path, so it also fires in
        # "regular" mode and for targets with no other endpoints to harvest identifiers from.)
        if endpoint.method == "GET":
            for probe_method in ("DELETE", "PUT"):
                try:
                    resp = await ctx.client.request(
                        probe_method, url, headers=ctx.headers, cookies=ctx.cookies,
                        params=ctx.query_params, auth=ctx.httpx_auth,
                    )
                except Exception:
                    continue
                if resp.status_code not in REJECTION_STATUSES:
                    req_ev, resp_ev = self.format_evidence(f"{probe_method} {url}", resp)
                    findings.append(self.build_verb_tampering_finding(endpoint, probe_method, url, req_ev, resp_ev))

        # 2) Sensitive path-name heuristic: admin/internal/management endpoints
        # reachable with the currently configured (typically non-admin) credentials.
        lowered_path = endpoint.path.lower()
        if any(hint in lowered_path for hint in ADMIN_PATH_HINTS):
            try:
                resp = await ctx.client.request(
                    endpoint.method, url, headers=ctx.headers, cookies=ctx.cookies,
                    params=ctx.query_params, auth=ctx.httpx_auth,
                )
            except Exception:
                return findings
            if resp.status_code == 200:
                req_ev, resp_ev = self.format_evidence(f"{endpoint.method} {url}", resp)
                findings.append(ModuleFinding(
                    title=f"Administrative endpoint reachable: {endpoint.method} {endpoint.path}",
                    severity="High",
                    owasp_category=self.owasp_category,
                    description=(
                        f"During security assessment, we observed that {endpoint.method} "
                        f"{endpoint.path}, which appears to be an administrative/internal "
                        f"function based on its path naming, returned HTTP 200 using the "
                        f"credentials configured for this scan."
                    ),
                    impact="If the configured credentials represent a standard (non-admin) user, this indicates a function-level authorization gap allowing privilege escalation.",
                    remediation="Verify server-side role/permission checks are enforced for every administrative function, independent of whether the path is 'hidden' or undocumented.",
                    endpoint_method=endpoint.method,
                    endpoint_path=endpoint.path,
                    references=["https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"],
                    cvss_score="7.7 (High) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
                    evidence_request=req_ev,
                    evidence_response=resp_ev,
                ))

        return findings
