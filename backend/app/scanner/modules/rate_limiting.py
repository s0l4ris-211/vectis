import asyncio
import re
from typing import List
from .base import ScanModule, ScanContext, ModuleFinding


class RateLimitingModule(ScanModule):
    key = "rate_limiting"
    name = "Unrestricted Resource Consumption"
    owasp_category = "API4:2023 Unrestricted Resource Consumption"

    # Number of concurrent requests in the burst test
    BURST_COUNT = 20

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        findings += await self._check_rate_limit(ctx, endpoint)
        findings += await self._check_version_downgrade_rate_limit(ctx, endpoint)
        return findings

    async def _check_rate_limit(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        """Sends a burst of concurrent requests and checks if any returns 429.
        Absence of 429 = no rate limiting observed."""
        url = self.build_url(ctx.base_url, endpoint.path)

        async def make_request():
            try:
                return await ctx.client.request(
                    endpoint.method, url, headers=ctx.headers,
                    cookies=ctx.cookies, params=ctx.query_params, auth=ctx.httpx_auth,
                )
            except Exception:
                return None

        responses = await asyncio.gather(*[make_request() for _ in range(self.BURST_COUNT)])
        valid = [r for r in responses if r is not None]
        if not valid:
            return []

        has_429 = any(r.status_code == 429 for r in valid)
        if has_429:
            return []

        req_ev = f"{endpoint.method} {url} (×{self.BURST_COUNT} concurrent)"
        resp_ev = f"All {len(valid)} responses: status codes = {set(r.status_code for r in valid)}"
        return [ModuleFinding(
            title=f"No rate limiting observed on {endpoint.method} {endpoint.path}",
            severity="Medium",
            owasp_category=self.owasp_category,
            description=(
                f"During security assessment, we sent {self.BURST_COUNT} concurrent requests to "
                f"{endpoint.method} {endpoint.path} and none returned HTTP 429. This endpoint "
                f"does not appear to enforce a per-user or per-IP request rate limit."
            ),
            impact="An attacker can enumerate objects, brute-force credentials, or abuse resource-intensive operations at will.",
            remediation=(
                "Implement rate limiting at the API gateway or application level for all endpoints. "
                "Return HTTP 429 with a Retry-After header when limits are exceeded. "
                "Credential and OTP endpoints must have the strictest limits (max 5 attempts with lockout)."
            ),
            endpoint_method=endpoint.method, endpoint_path=endpoint.path,
            references=["https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"],
            cvss_score="5.3 (Medium) - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
            evidence_request=req_ev, evidence_response=resp_ev,
        )]

    async def _check_version_downgrade_rate_limit(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        """crAPI Ch3 / 8.2: the v3 OTP endpoint has strict attempt limits;
        the v2 path (same resource, older version) has none. We detect this by:
        1. Finding versioned paths like /v3/...
        2. Substituting earlier version numbers (v2, v1)
        3. Checking whether the older path still responds (not 404)
        4. Burst-testing the older path for rate limiting
        If the older version responds AND has no rate limit while we
        know (or suspect) the current version does, we flag it."""
        findings: List[ModuleFinding] = []

        # Only applicable to versioned paths
        version_match = re.search(r'/(v)(\d+)/', endpoint.path, re.IGNORECASE)
        if not version_match:
            return findings

        current_version = int(version_match.group(2))
        if current_version <= 1:
            return findings  # already oldest version

        prefix = version_match.group(1)  # 'v' or 'V'

        for older_v in range(current_version - 1, 0, -1):
            older_path = endpoint.path.replace(
                f"/{prefix}{current_version}/",
                f"/{prefix}{older_v}/",
                1
            )
            older_url = self.build_url(ctx.base_url, older_path)

            # First check if the older path exists at all
            try:
                probe = await ctx.client.request(
                    endpoint.method, older_url, headers=ctx.headers,
                    cookies=ctx.cookies, params=ctx.query_params, auth=ctx.httpx_auth,
                )
            except Exception:
                continue

            if probe.status_code == 404:
                continue  # older version not deployed

            # Older version exists - burst-test it for rate limiting
            async def make_old_request(u=older_url):
                try:
                    return await ctx.client.request(
                        endpoint.method, u, headers=ctx.headers,
                        cookies=ctx.cookies, params=ctx.query_params, auth=ctx.httpx_auth,
                    )
                except Exception:
                    return None

            responses = await asyncio.gather(*[make_old_request() for _ in range(self.BURST_COUNT)])
            valid = [r for r in responses if r is not None]
            has_429 = any(r.status_code == 429 for r in valid)

            if not has_429:
                req_ev = f"{endpoint.method} {older_url} (×{self.BURST_COUNT} concurrent)"
                resp_ev = f"Older {prefix}{older_v} path exists (HTTP {probe.status_code}) and returned no 429 on burst."
                findings.append(ModuleFinding(
                    title=f"Rate-limit bypass via version downgrade: {prefix}{current_version}→{prefix}{older_v} on {endpoint.path}",
                    severity="High",
                    owasp_category=self.owasp_category,
                    description=(
                        f"During security assessment, we observed that {endpoint.path} (v{current_version}) "
                        f"may enforce rate limiting, but an older version of the same endpoint "
                        f"({older_path}) is still accessible and returned no HTTP 429 on a "
                        f"{self.BURST_COUNT}-request burst. An attacker can bypass rate limits "
                        f"on the current version by targeting the older, unprotected version — "
                        f"exactly the technique used to brute-force OTP codes in crAPI Challenge 3."
                    ),
                    impact=(
                        "An attacker can brute-force OTPs, passwords, or other secrets against the "
                        "older API version, bypassing the rate limit controls added to the current version."
                    ),
                    remediation=(
                        "Decommission all older API versions that are no longer needed. "
                        "If older versions must remain, apply identical security controls "
                        "(rate limiting, authentication, authorization) to every version of every endpoint. "
                        "Use the Inventory module findings to track all live API versions."
                    ),
                    endpoint_method=endpoint.method, endpoint_path=older_path,
                    references=["https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
                                "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"],
                    cvss_score="8.1 (High) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                    evidence_request=req_ev, evidence_response=resp_ev,
                ))
                break  # one confirmed downgrade per endpoint is enough

        return findings
