import re
from typing import List
from .base import ScanModule, ScanContext, ModuleFinding

# Matches a run of 13-19 digits, optionally grouped with spaces or dashes
# (how PANs are commonly displayed) - deliberately permissive at the regex
# stage; the Luhn check below is what actually filters out random numbers
# (order IDs, timestamps, phone numbers) that happen to be the right length.
PAN_CANDIDATE_PATTERN = re.compile(r"\b(?:\d[ -]?){13,19}\b")

CVV_FIELD_PATTERN = re.compile(
    r'"(cvv|cvv2|cvc|card_cvv|security_code|cardsecuritycode)"\s*:\s*"?(\d{3,4})"?',
    re.IGNORECASE,
)


def _luhn_valid(digits: str) -> bool:
    """Standard Luhn checksum - every real PAN passes this; a random
    13-19 digit number (order ID, phone number, timestamp) very rarely
    does by chance (~1 in 10), which is what keeps this module's false
    positive rate low without needing a live card-brand BIN list."""
    total = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        n = int(d)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _find_valid_pans(text: str) -> List[str]:
    found = []
    for match in PAN_CANDIDATE_PATTERN.finditer(text):
        digits_only = re.sub(r"[ -]", "", match.group())
        if 13 <= len(digits_only) <= 19 and _luhn_valid(digits_only):
            found.append(digits_only)
    return found


class CardDataExposureModule(ScanModule):
    key = "card_data_exposure"
    name = "PCI DSS - Cardholder Data Exposure"
    owasp_category = "PCI DSS: Cardholder Data Exposure"

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        headers = dict(ctx.headers)
        try:
            if endpoint.method in ("POST", "PUT", "PATCH"):
                body = self.build_sample_body(endpoint.request_body_schema)
                headers["Content-Type"] = "application/json"
                import json
                resp = await ctx.client.request(
                    endpoint.method, self.build_url(ctx.base_url, endpoint.path), headers=headers,
                    cookies=ctx.cookies, params=ctx.query_params, auth=ctx.httpx_auth,
                    content=json.dumps(body) if body else None,
                )
            else:
                resp = await ctx.client.request(
                    endpoint.method, self.build_url(ctx.base_url, endpoint.path), headers=headers,
                    cookies=ctx.cookies, params=ctx.query_params, auth=ctx.httpx_auth,
                )
        except Exception:
            return []

        if resp.status_code not in (200, 201):
            return []

        body_text = resp.text
        findings: List[ModuleFinding] = []
        is_unencrypted = ctx.base_url.lower().startswith("http://")

        pans = _find_valid_pans(body_text)
        if pans:
            masked_examples = [p[:6] + "*" * (len(p) - 10) + p[-4:] for p in pans[:3]]
            req_ev, resp_ev = self.format_evidence(f"{endpoint.method} {self.build_url(ctx.base_url, endpoint.path)}", resp)
            findings.append(ModuleFinding(
                title=f"Unmasked card number (PAN) exposed in response: {endpoint.method} {endpoint.path}",
                severity="Critical",
                owasp_category=self.owasp_category,
                description=(
                    f"During security assessment, we observed that the response body of "
                    f"{endpoint.method} {endpoint.path} contained {len(pans)} Luhn-valid card "
                    f"number(s), displayed in full rather than masked (e.g. {masked_examples[0]})."
                    + (" The connection to this target is not using HTTPS, so this data was also "
                       "transmitted unencrypted." if is_unencrypted else "")
                ),
                impact=(
                    "Full, unmasked card numbers returned by an API are a direct PCI DSS violation and "
                    "a critical data breach risk - any client or intermediary with access to this "
                    "response (browser history, logs, proxies, a compromised frontend) gains the full PAN."
                ),
                remediation=(
                    "Mask the PAN in all API responses to at most the first 6 and last 4 digits "
                    "(PCI DSS Requirement 3.3.1), and ensure card data is only ever handled by "
                    "PCI-scoped systems - most applications should tokenize card data at capture time "
                    "and never have the full PAN pass through application-layer APIs at all."
                ),
                endpoint_method=endpoint.method,
                endpoint_path=endpoint.path,
                references=["https://www.pcisecuritystandards.org/documents/PCIDSS_QRGv3.pdf"],
                cvss_score="9.1 (Critical) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                evidence_request=req_ev,
                evidence_response=resp_ev,
            ))

        cvv_matches = CVV_FIELD_PATTERN.findall(body_text)
        if cvv_matches:
            req_ev, resp_ev = self.format_evidence(f"{endpoint.method} {self.build_url(ctx.base_url, endpoint.path)}", resp)
            findings.append(ModuleFinding(
                title=f"CVV/security code returned in response: {endpoint.method} {endpoint.path}",
                severity="Critical",
                owasp_category=self.owasp_category,
                description=(
                    f"During security assessment, we observed that the response body of "
                    f"{endpoint.method} {endpoint.path} contained a CVV/security-code field "
                    f"({', '.join(sorted(set(m[0] for m in cvv_matches)))}) with a populated value."
                ),
                impact=(
                    "PCI DSS explicitly prohibits storing the CVV/CVV2 after transaction authorization "
                    "under any circumstances. An API that returns it at all indicates it is very likely "
                    "being stored server-side too, which is a severe compliance violation regardless of "
                    "whether this specific response is otherwise access-controlled correctly."
                ),
                remediation=(
                    "Never store the CVV/CVV2 after authorization completes, and never include it in any "
                    "API response - it should only ever flow from the client directly to the payment "
                    "processor at transaction time."
                ),
                endpoint_method=endpoint.method,
                endpoint_path=endpoint.path,
                references=["https://www.pcisecuritystandards.org/documents/PCIDSS_QRGv3.pdf"],
                cvss_score="9.1 (Critical) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                evidence_request=req_ev,
                evidence_response=resp_ev,
            ))

        return findings
