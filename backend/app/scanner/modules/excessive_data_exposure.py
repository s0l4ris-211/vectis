import json
import re
from typing import List
from .base import ScanModule, ScanContext, ModuleFinding

SENSITIVE_KEY_PATTERN = re.compile(
    r'"(password|passwd|pwd|secret|api[_-]?key|private[_-]?key|ssn|social_security|'
    r'credit_card|card_number|cvv|token|access_token|refresh_token|auth)"\s*:',
    re.IGNORECASE,
)


class ExcessiveDataExposureModule(ScanModule):
    key = "excessive_data_exposure"
    name = "Excessive Data Exposure"
    owasp_category = "API3:2023 Broken Object Property Level Authorization"

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        """Inspects the RESPONSE body for sensitive-looking fields the API
        returns even when the client didn't need them - the classic
        excessive-data-exposure pattern. This matters just as much on
        POST/PUT/PATCH (an object-creation/update endpoint frequently echoes
        the full object back, including fields the client shouldn't see) as
        it does on GET, so this module now covers every method rather than
        only GET."""
        url = self.build_url(ctx.base_url, endpoint.path)
        headers = dict(ctx.headers)

        try:
            if endpoint.method in ("POST", "PUT", "PATCH"):
                body = self.build_sample_body(endpoint.request_body_schema)
                headers["Content-Type"] = "application/json"
                resp = await ctx.client.request(
                    endpoint.method, url, headers=headers, cookies=ctx.cookies,
                    params=ctx.query_params, auth=ctx.httpx_auth,
                    content=json.dumps(body) if body else None,
                )
            else:
                resp = await ctx.client.request(
                    endpoint.method, url, headers=headers, cookies=ctx.cookies,
                    params=ctx.query_params, auth=ctx.httpx_auth,
                )
        except Exception:
            return []

        if resp.status_code not in (200, 201):
            return []

        body_text = resp.text
        matches = set(m.group(1).lower() for m in SENSITIVE_KEY_PATTERN.finditer(body_text))
        if not matches:
            return []

        req_ev, resp_ev = self.format_evidence(f"{endpoint.method} {url}", resp)
        return [ModuleFinding(
            title=f"Sensitive fields exposed in response: {endpoint.method} {endpoint.path}",
            severity="Medium",
            owasp_category=self.owasp_category,
            description=(
                f"During security assessment, we observed that the response body of "
                f"{endpoint.method} {endpoint.path} included the following sensitive-looking "
                f"field name(s): {', '.join(sorted(matches))}. Returning such fields directly "
                f"from the API, rather than filtering them server-side, increases the risk of "
                f"unintended data disclosure - this is particularly relevant on write endpoints "
                f"that echo the full created/updated object back to the caller."
            ),
            impact=(
                "Sensitive attributes may be exposed to any client capable of calling this "
                "endpoint, even where the client only needs a subset of the object's fields, "
                "increasing the impact of any authorization flaw elsewhere in the API."
            ),
            remediation=(
                "Apply an explicit response schema/DTO per endpoint that returns only the "
                "fields the client needs, rather than serializing internal data models directly, "
                "and ensure secrets/tokens are never included in API responses - including the "
                "response to the request that created or updated the object."
            ),
            endpoint_method=endpoint.method,
            endpoint_path=endpoint.path,
            references=["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"],
            cvss_score="5.3 (Medium) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
            evidence_request=req_ev,
            evidence_response=resp_ev,
        )]
