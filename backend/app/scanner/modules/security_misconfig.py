import re
from typing import List
from .base import ScanModule, ScanContext, ModuleFinding

RECOMMENDED_HEADERS = {
    "x-content-type-options": "Prevents MIME-sniffing attacks.",
    "strict-transport-security": "Enforces HTTPS and mitigates downgrade/MITM attacks.",
    "x-frame-options": "Mitigates clickjacking (or use Content-Security-Policy: frame-ancestors).",
}

# Framework/language-specific verbose-error signatures. Kept broad on purpose - a single
# false-positive match just adds one Medium finding that's easy for a human to dismiss,
# while a missing signature means a real information-disclosure bug is silently skipped
# (this used to only cover Python/Java/.NET/PHP/Oracle and would miss, say, every
# Node.js/Express stack trace - the most common stack among intentionally-vulnerable
# labs like crAPI/DVAPI/DVWA's modern siblings).
ERROR_SIGNATURES = [
    # Python
    "Traceback (most recent call last)", "File \"/", "line 1, in <module>",
    # Java / Spring / .NET
    "at System.", "java.lang.", "java.sql.", "org.springframework", "Microsoft OLE DB Provider",
    "Unhandled Exception", "System.Exception", "System.NullReferenceException",
    # PHP
    "Fatal error:", "Warning: mysql_", "Warning: include(", "on line <b>", "Stack trace:\n#0",
    # Ruby / Rails
    "ActiveRecord::", "app/controllers/", "NoMethodError",
    # Databases
    "ORA-", "SQLSTATE[", "You have an error in your SQL syntax",
    # Node.js / Express - the most common gap in the old signature list
    "node_modules/", "at Layer.handle", "at Function.handle", "at Route.dispatch",
    "at process.processTicksAndRejections", "at Object.<anonymous>", "at module.exports",
    "JsonWebTokenError", "TokenExpiredError", "MongoError", "MongooseError",
    "ValidationError:", "CastError:", "TypeError:", "ReferenceError:", "SyntaxError:",
    # Generic
    "stack trace", "Whitelabel Error Page", "<pre>Cannot ", "DEBUG = True", "debug=True",
]

# Node/V8-style stack frames: "    at someFunction (/path/to/file.js:12:34)". Two or more of
# these lines appearing together is a strong, language-agnostic signal on its own, independent
# of the specific keyword list above (catches frameworks/patterns not explicitly enumerated).
_STACK_FRAME_RE = re.compile(r"^\s*at\s+\S.*:\d+:\d+\)?\s*$", re.MULTILINE)
# A literal "stack" key in a JSON error body - very common in Express apps that forward
# err.stack straight into the response (exactly DVAPI's security-misconfiguration challenge).
_JSON_STACK_KEY_RE = re.compile(r'"stack"\s*:\s*"')


def _looks_like_stack_trace(body_text: str) -> bool:
    if not body_text:
        return False
    if _JSON_STACK_KEY_RE.search(body_text):
        return True
    return len(_STACK_FRAME_RE.findall(body_text)) >= 2


class SecurityMisconfigModule(ScanModule):
    key = "security_misconfig"
    name = "Security Misconfiguration"
    owasp_category = "API8:2023 Security Misconfiguration"

    def _verbose_error_finding(self, endpoint, method: str, url: str, resp, trigger: str) -> ModuleFinding:
        req_ev, resp_ev = self.format_evidence(f"{method} {url}", resp)
        return ModuleFinding(
            title=f"Verbose error / stack trace disclosure on {method} {endpoint.path}",
            severity="Medium",
            owasp_category=self.owasp_category,
            description=(
                f"During security assessment, we observed that {method} {endpoint.path} "
                f"returned a verbose error response (HTTP {resp.status_code}) containing internal "
                f"stack trace or framework debug details{trigger}. The response body includes "
                f"file paths and/or a call stack that should never reach an end user."
            ),
            impact=(
                "Verbose errors disclose internal file paths, the framework/library versions in use, "
                "and application logic (which function handled the request, which library raised the "
                "error), significantly aiding an attacker in fingerprinting the stack and crafting "
                "further exploits. Some frameworks forward the raw exception object to the client, "
                "which can also leak data never intended to be returned."
            ),
            remediation=(
                "Disable debug/verbose error output in production (e.g. a generic Express error "
                "handler that never sends err.stack to the client) and return a generic error message "
                "with a correlation ID for support, logging full details only server-side."
            ),
            endpoint_method=method,
            endpoint_path=endpoint.path,
            references=["https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/"],
            evidence_request=req_ev,
            evidence_response=resp_ev,
        )

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        url = self.build_url(ctx.base_url, endpoint.path)

        try:
            resp = await ctx.client.request(
                endpoint.method, url, headers=ctx.headers, cookies=ctx.cookies,
                params=ctx.query_params, auth=ctx.httpx_auth,
            )
        except Exception:
            return findings

        missing = [h for h in RECOMMENDED_HEADERS if h not in {k.lower() for k in resp.headers.keys()}]
        if missing:
            req_ev, resp_ev = self.format_evidence(f"{endpoint.method} {url}", resp)
            findings.append(ModuleFinding(
                title=f"Missing security headers on {endpoint.method} {endpoint.path}",
                severity="Low",
                owasp_category=self.owasp_category,
                description=(
                    f"During security assessment, we observed that the response from "
                    f"{endpoint.method} {endpoint.path} did not include the following recommended "
                    f"security header(s): {', '.join(missing)}."
                ),
                impact="Absence of these headers weakens defense-in-depth against MIME-sniffing, protocol downgrade, and clickjacking-style attacks.",
                remediation="Configure the API gateway/web server or application middleware to add the missing security headers on all responses.",
                endpoint_method=endpoint.method,
                endpoint_path=endpoint.path,
                references=["https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/"],
                evidence_request=req_ev,
                evidence_response=resp_ev,
            ))

        server_hdr = resp.headers.get("server", "")
        powered_by = resp.headers.get("x-powered-by", "")
        if server_hdr or powered_by:
            req_ev, resp_ev = self.format_evidence(f"{endpoint.method} {url}", resp)
            findings.append(ModuleFinding(
                title=f"Server/technology banner disclosure on {endpoint.method} {endpoint.path}",
                severity="Informational",
                owasp_category=self.owasp_category,
                description=(
                    f"During security assessment, we observed that the response revealed backend "
                    f"technology details via header(s): "
                    f"{'Server: ' + server_hdr if server_hdr else ''} "
                    f"{'X-Powered-By: ' + powered_by if powered_by else ''}".strip()
                ),
                impact="Version/technology disclosure aids attackers in fingerprinting the stack and targeting known CVEs.",
                remediation="Suppress or genericize Server and X-Powered-By headers at the gateway/web server level.",
                endpoint_method=endpoint.method,
                endpoint_path=endpoint.path,
                references=["https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/"],
                evidence_request=req_ev,
                evidence_response=resp_ev,
            ))

        # CORS misconfiguration: reflecting/allowing any origin WITH credentials enabled lets
        # a malicious page read authenticated responses on behalf of a logged-in victim.
        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "").lower()
        if acao == "*" and acac == "true":
            req_ev, resp_ev = self.format_evidence(f"{endpoint.method} {url}", resp)
            findings.append(ModuleFinding(
                title=f"CORS misconfiguration: wildcard origin with credentials on {endpoint.method} {endpoint.path}",
                severity="High",
                owasp_category=self.owasp_category,
                description=(
                    f"During security assessment, {endpoint.method} {endpoint.path} returned "
                    f"'Access-Control-Allow-Origin: *' together with "
                    f"'Access-Control-Allow-Credentials: true'. Per the Fetch/CORS specification "
                    f"browsers should reject this combination, but some server frameworks instead "
                    f"dynamically reflect the request's Origin header back as '*' is written here, "
                    f"which behaves like allowing any origin with credentials in practice."
                ),
                impact=(
                    "Any website a logged-in victim visits can make authenticated, credentialed "
                    "requests to this API (cookies/session sent automatically by the browser) and "
                    "read the response, effectively allowing cross-site data theft of the victim's "
                    "own account data."
                ),
                remediation=(
                    "Never combine a wildcard/reflected Access-Control-Allow-Origin with "
                    "Access-Control-Allow-Credentials: true. Maintain an explicit allow-list of "
                    "trusted origins instead."
                ),
                endpoint_method=endpoint.method,
                endpoint_path=endpoint.path,
                references=["https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/"],
                evidence_request=req_ev,
                evidence_response=resp_ev,
            ))

        body_text = resp.text if resp.status_code >= 400 else ""
        if any(sig in body_text for sig in ERROR_SIGNATURES) or _looks_like_stack_trace(body_text):
            findings.append(self._verbose_error_finding(endpoint, endpoint.method, url, resp, ""))

        # A valid request rarely exercises an app's error-handling code path at all - deliberately
        # send one with a malformed Authorization value (when auth is configured) to provoke the
        # same class of bug broken_auth.py tests for a successful BYPASS: here we're checking
        # whether the REJECTION itself leaks a stack trace, which is a distinct, equally common bug
        # (e.g. an unguarded jwt.verify() call whose thrown error is forwarded straight to the client).
        if ctx.headers.get("Authorization") or ctx.cookies:
            tampered_headers = dict(ctx.headers)
            if "Authorization" in tampered_headers:
                tampered_headers["Authorization"] = "Bearer not.a.validtoken"
            tampered_cookies = {k: "not-a-valid-token" for k in ctx.cookies} if ctx.cookies else ctx.cookies
            try:
                bad_auth_resp = await ctx.client.request(
                    endpoint.method, url, headers=tampered_headers, cookies=tampered_cookies,
                    params=ctx.query_params,
                )
            except Exception:
                bad_auth_resp = None
            if bad_auth_resp is not None:
                bad_body = bad_auth_resp.text if bad_auth_resp.status_code >= 400 else ""
                if any(sig in bad_body for sig in ERROR_SIGNATURES) or _looks_like_stack_trace(bad_body):
                    findings.append(self._verbose_error_finding(
                        endpoint, endpoint.method, url, bad_auth_resp,
                        " when an invalid/malformed authentication token was supplied (the normal "
                        "request did not trigger this - it only appears on the error path)",
                    ))

        return findings
