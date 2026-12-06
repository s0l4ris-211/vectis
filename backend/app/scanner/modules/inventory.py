from typing import List
from .base import ScanModule, ScanContext, ModuleFinding

# (path, what a genuine hit's body should contain, case-insensitive) - documentation/spec/
# debug endpoints that are routinely left exposed in production. A separate control request
# to an obviously-nonexistent path is used to filter out apps (mostly SPAs) that return 200
# with the same fallback page for literally any path, so only a path whose response both
# looks right for its kind AND differs from that fallback is reported.
EXPOSED_DOC_PROBES = [
    ("/swagger.json", ("swagger", "openapi", '"paths"')),
    ("/swagger-ui.html", ("swagger",)),
    ("/swagger-ui/index.html", ("swagger",)),
    ("/swagger-ui/", ("swagger",)),
    ("/api-docs", ("swagger", "openapi", '"paths"')),
    ("/v2/api-docs", ("swagger", "openapi", '"paths"')),
    ("/v3/api-docs", ("swagger", "openapi", '"paths"')),
    ("/openapi.json", ("openapi", '"paths"')),
    ("/openapi.yaml", ("openapi:", "paths:")),
    ("/.well-known/openapi.json", ("openapi", '"paths"')),
    ("/redoc", ("redoc",)),
    ("/graphql", ('"__schema"', '"errors"', "graphql")),
    ("/actuator", ('"_links"', "actuator")),
    ("/actuator/health", ('"status"',)),
    ("/actuator/env", ("propertysources", "activeprofiles")),
    ("/metrics", ("# help", "# type")),
    ("/.env", ("=",)),
    ("/.git/HEAD", ("ref:",)),
    ("/server-status", ("apache", "server status")),
]

VERSION_PATTERNS = ["/v1/", "/v2/", "/v3/", "/beta/", "/old/", "/legacy/", "/internal/"]
SHADOW_HINTS = ["test", "debug", "dev", "staging", "temp", "backup", "old", "copy", "swagger", "actuator"]


class InventoryManagementModule(ScanModule):
    key = "inventory"
    name = "Improper Inventory Management"
    owasp_category = "API9:2023 Improper Inventory Management"

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        lowered = endpoint.path.lower()

        if endpoint.source == "manual":
            return findings  # only meaningful for spec-driven/crawled inventories

        # Shadow/legacy path naming heuristic
        if any(hint in lowered for hint in SHADOW_HINTS):
            findings.append(ModuleFinding(
                title=f"Possible shadow/legacy endpoint in inventory: {endpoint.method} {endpoint.path}",
                severity="Low",
                owasp_category=self.owasp_category,
                description=(
                    f"During security assessment, we observed that {endpoint.method} "
                    f"{endpoint.path} is present in the imported API inventory with naming "
                    f"that suggests a debug, staging, or legacy purpose. Such endpoints are "
                    f"commonly left exposed with weaker controls than production endpoints."
                ),
                impact="Debug/legacy/staging endpoints frequently bypass hardening applied to the main API surface and can leak internal data or functionality.",
                remediation="Maintain a current inventory of all exposed API versions/environments, retire deprecated endpoints, and ensure non-production endpoints are not reachable from production networks.",
                endpoint_method=endpoint.method,
                endpoint_path=endpoint.path,
                references=["https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"],
                evidence_request=f"Present in imported spec as: {endpoint.method} {endpoint.path}",
                evidence_response="(inventory heuristic - not a live request)",
            ))

        return findings

    @staticmethod
    def find_duplicate_versions(endpoints) -> List[ModuleFinding]:
        """Given all endpoints for a target, flag when the same logical resource
        exists under multiple API versions (e.g. /v1/users and /v2/users) -
        run once per scan rather than per-endpoint."""
        findings: List[ModuleFinding] = []
        by_normalized = {}
        for ep in endpoints:
            normalized = ep.path
            for v in VERSION_PATTERNS:
                normalized = normalized.replace(v, "/{version}/")
            by_normalized.setdefault(normalized, []).append(ep)

        for normalized, group in by_normalized.items():
            versions = {ep.path for ep in group}
            if len(versions) > 1:
                findings.append(ModuleFinding(
                    title=f"Multiple API versions exposed for the same resource: {normalized}",
                    severity="Informational",
                    owasp_category="API9:2023 Improper Inventory Management",
                    description=(
                        f"During security assessment, we observed multiple versions of the "
                        f"same logical resource exposed simultaneously: {', '.join(sorted(versions))}."
                    ),
                    impact="Older API versions often lack security fixes and controls applied to the current version, expanding the attack surface.",
                    remediation="Document a clear API versioning and deprecation policy, and disable older versions once clients have migrated.",
                    endpoint_method="",
                    endpoint_path=normalized,
                    references=["https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"],
                ))
        return findings

    @classmethod
    async def probe_exposed_docs(cls, ctx: ScanContext) -> List[ModuleFinding]:
        """Actively probes the target's base URL (not the imported inventory) for common
        API documentation/spec/debug endpoints left exposed in production - a swagger/
        OpenAPI spec publicly reachable is itself an inventory-management finding (it
        documents the FULL internal API surface, including anything not covered by
        whatever collection was imported for this scan) and is explicitly called out by
        DVAPI's own API9 challenge. Runs once per scan, not per imported endpoint."""
        findings: List[ModuleFinding] = []

        # Control: an obviously-nonexistent path, to filter out SPAs/catch-all routes that
        # return 200 with the same fallback body for literally any path.
        control_path = "/this-definitely-does-not-exist-" + "x" * 12
        try:
            control_resp = await ctx.client.request(
                "GET", cls.build_url(ctx.base_url, control_path),
                headers=ctx.headers, cookies=ctx.cookies, auth=ctx.httpx_auth,
            )
            control_text = control_resp.text.lower() if control_resp.status_code == 200 else ""
        except Exception:
            control_text = None  # unknown - fall back to keyword-match alone

        for path, keywords in EXPOSED_DOC_PROBES:
            url = cls.build_url(ctx.base_url, path)
            try:
                resp = await ctx.client.request(
                    "GET", url, headers=ctx.headers, cookies=ctx.cookies, auth=ctx.httpx_auth,
                )
            except Exception:
                continue
            if resp.status_code != 200 or len(resp.content) == 0:
                continue
            body_lower = resp.text.lower()
            keyword_hit = any(k in body_lower for k in keywords)
            if not keyword_hit:
                continue
            if control_text is not None and body_lower == control_text:
                continue  # identical to the "doesn't exist" fallback - not a real hit

            req_ev, resp_ev = cls.format_evidence(f"GET {url}", resp)
            findings.append(ModuleFinding(
                title=f"API documentation/debug endpoint publicly exposed: {path}",
                severity="Medium",
                owasp_category="API9:2023 Improper Inventory Management",
                description=(
                    f"During security assessment, we observed that {url} is publicly reachable "
                    f"and returns what appears to be a live API specification, documentation UI, "
                    f"or operational/debug endpoint, without requiring authentication."
                ),
                impact=(
                    "A publicly exposed spec/documentation endpoint reveals the API's full "
                    "surface - including endpoints never shared with this assessment - making "
                    "it trivial for an attacker to enumerate functionality to target. "
                    "Operational endpoints (actuator/metrics/env/.git) can additionally leak "
                    "configuration, credentials, or internal environment details directly."
                ),
                remediation=(
                    "Remove or restrict access to documentation and operational endpoints in "
                    "production (require authentication, bind to an internal-only network, or "
                    "disable them entirely in the production build)."
                ),
                endpoint_method="GET",
                endpoint_path=path,
                references=["https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"],
                evidence_request=req_ev,
                evidence_response=resp_ev,
            ))
        return findings
