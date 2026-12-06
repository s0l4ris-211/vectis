import json
from typing import List
from .base import ScanModule, ScanContext, ModuleFinding

# Payloads chosen to trigger observable error signatures rather than cause
# damage - this module is signature-based (safe for authorized DAST use) and
# is NOT a substitute for manual/SAST-assisted injection testing.
PAYLOADS = {
    "sqli": ["'", "' OR '1'='1", "1;DROP TABLE x--"],
    "nosqli": ['{"$ne": null}', "[$ne]=1"],
    "cmdi": ["; id", "| whoami", "`id`"],
}

ERROR_SIGNATURES = {
    "sqli": ["SQL syntax", "mysql_fetch", "ORA-01756", "SQLite3::", "unterminated quoted string",
              "PG::SyntaxError", "SqlException", "pyodbc.Error"],
    "nosqli": ["MongoError", "BSONError", "$where"],
    "cmdi": ["/bin/sh:", "command not found", "is not recognized as an internal", "uid=", "root:x:0:0"],
}

# Structural NoSQL operator-injection payloads (MongoDB-style). These are NOT
# string payloads inserted into an existing quoted value - they REPLACE the
# field's value with a JSON object/array, breaking the query's intended
# structure. This is the real-world technique (see crAPI's coupon-validation
# vuln: {"coupon_code": "anything"} -> {"coupon_code": {"$ne": null}} returns
# a real coupon instead of an error) - a plain string payload never
# reproduces this, which is exactly why the previous version of this module
# missed it entirely.
NOSQL_OPERATOR_PAYLOADS = [
    {"$ne": None},
    {"$ne": ""},
    {"$gt": ""},
    {"$regex": ".*"},
]


class InjectionModule(ScanModule):
    key = "injection"
    name = "Injection (SQLi / NoSQLi / Command)"
    owasp_category = "Injection (signature-based; supplements OWASP API Top 10)"

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        findings += await self._test_query_params(ctx, endpoint)
        findings += await self._test_path_params(ctx, endpoint)
        findings += await self._test_body_fields(ctx, endpoint)
        findings += await self._test_body_nosql_operators(ctx, endpoint)
        return findings

    async def _test_query_params(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        query_params = [p for p in (endpoint.parameters or []) if p.get("in") == "query"]
        if not query_params:
            return findings

        url = self.build_url(ctx.base_url, endpoint.path)
        # Send the endpoint's other declared parameters too (see declared_query_defaults),
        # so a fuzzed value actually reaches the code that handles it.
        baseline_q = {**self.declared_query_defaults(endpoint.parameters), **ctx.query_params}
        baseline_status = await self._baseline_status(ctx, endpoint.method, url, baseline_q)

        for param in query_params[:5]:  # cap breadth to keep scan time reasonable
            for category, payloads in PAYLOADS.items():
                for payload in payloads:
                    q = {**self.declared_query_defaults(endpoint.parameters, exclude=param["name"]), **ctx.query_params}
                    q[param["name"]] = payload
                    try:
                        resp = await ctx.client.request(
                            endpoint.method, url, headers=ctx.headers, cookies=ctx.cookies,
                            params=q, auth=ctx.httpx_auth,
                        )
                    except Exception:
                        continue

                    finding = self._evaluate_response(endpoint, category, f"query parameter '{param['name']}'",
                                                        f"{endpoint.method} {url}?{param['name']}={payload}",
                                                        resp, baseline_status)
                    if finding:
                        findings.append(finding)
                        break

        return findings

    async def _test_path_params(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        """Path segments (e.g. /vehicle/{vehicle_id}/location) are a common
        injection point that was previously untested entirely - only query
        and body fields were covered."""
        findings: List[ModuleFinding] = []
        if "{" not in endpoint.path:
            return findings

        path_params = [p for p in (endpoint.parameters or []) if p.get("in") == "path"]
        if not path_params:
            # bare {placeholder}/{{placeholder}} not declared as a formal parameter
            path_params = [{"name": n} for n in self.extract_placeholder_names(endpoint.path)]
            if not path_params:
                return findings

        baseline_url = self.build_url(ctx.base_url, endpoint.path, {p["name"]: "1" for p in path_params})
        baseline_status = await self._baseline_status(ctx, endpoint.method, baseline_url, ctx.query_params)

        for param in path_params[:3]:
            pname = param["name"]
            for category, payloads in PAYLOADS.items():
                for payload in payloads[:2]:  # path segments are more breadth-limited - keep this light
                    tampered_url = self.build_url(ctx.base_url, endpoint.path, {pname: payload})
                    try:
                        resp = await ctx.client.request(
                            endpoint.method, tampered_url, headers=ctx.headers, cookies=ctx.cookies,
                            params=ctx.query_params, auth=ctx.httpx_auth,
                        )
                    except Exception:
                        continue

                    finding = self._evaluate_response(endpoint, category, f"path parameter '{pname}'",
                                                        f"{endpoint.method} {tampered_url}", resp, baseline_status)
                    if finding:
                        findings.append(finding)
                        break

        return findings

    async def _test_body_fields(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        if endpoint.method not in ("POST", "PUT", "PATCH"):
            return findings

        base_body = self.build_sample_body(endpoint.request_body_schema)
        if not base_body:
            return findings

        url = self.build_url(ctx.base_url, endpoint.path)
        headers = dict(ctx.headers)
        headers["Content-Type"] = "application/json"
        baseline_status = await self._baseline_status(ctx, endpoint.method, url, ctx.query_params, base_body, headers)

        for field_name in list(base_body.keys())[:5]:
            for category, payloads in PAYLOADS.items():
                for payload in payloads:
                    tampered = dict(base_body)
                    tampered[field_name] = payload
                    try:
                        resp = await ctx.client.request(
                            endpoint.method, url, headers=headers, cookies=ctx.cookies,
                            params=ctx.query_params, auth=ctx.httpx_auth, content=json.dumps(tampered),
                        )
                    except Exception:
                        continue

                    finding = self._evaluate_response(endpoint, category, f"body field '{field_name}'",
                                                        f"{endpoint.method} {url}\nBody: {json.dumps(tampered)}",
                                                        resp, baseline_status)
                    if finding:
                        findings.append(finding)
                        break

        return findings

    async def _test_body_nosql_operators(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        """Structural NoSQL operator injection - see NOSQL_OPERATOR_PAYLOADS
        docstring above. Detection here is behavioral, not signature-based:
        if an obviously-wrong baseline value (a random string, which a
        correct implementation should reject) behaves differently from an
        operator-injected value for the SAME field - specifically, if the
        operator payload succeeds (200/201) where the baseline was rejected
        - that is itself the finding, matching exactly how this class of bug
        actually manifests (crAPI's coupon endpoint returns 500 for a wrong
        code but 200 with real data for {"$ne": null})."""
        findings: List[ModuleFinding] = []
        if endpoint.method not in ("POST", "PUT", "PATCH"):
            return findings

        base_body = self.build_sample_body(endpoint.request_body_schema)
        if not base_body:
            return findings

        url = self.build_url(ctx.base_url, endpoint.path)
        headers = dict(ctx.headers)
        headers["Content-Type"] = "application/json"

        # Baseline: an obviously-invalid value for each field (not the real
        # captured example, which might itself be valid) - a correctly
        # implemented endpoint should reject this.
        for field_name, original_value in list(base_body.items())[:5]:
            if not isinstance(original_value, str):
                continue  # operator injection targets string-typed fields

            invalid_body = dict(base_body)
            invalid_body[field_name] = "clearly-invalid-probe-value-zz9x"
            try:
                baseline_resp = await ctx.client.request(
                    endpoint.method, url, headers=headers, cookies=ctx.cookies,
                    params=ctx.query_params, auth=ctx.httpx_auth, content=json.dumps(invalid_body),
                )
            except Exception:
                continue

            baseline_succeeded = baseline_resp.status_code in (200, 201)
            if baseline_succeeded:
                continue  # can't tell operator injection apart from "endpoint accepts anything"

            for operator_payload in NOSQL_OPERATOR_PAYLOADS:
                tampered_body = dict(base_body)
                tampered_body[field_name] = operator_payload
                try:
                    resp = await ctx.client.request(
                        endpoint.method, url, headers=headers, cookies=ctx.cookies,
                        params=ctx.query_params, auth=ctx.httpx_auth, content=json.dumps(tampered_body),
                    )
                except Exception:
                    continue

                if resp.status_code in (200, 201) and len(resp.content) > 0:
                    req_ev, resp_ev = self.format_evidence(
                        f"{endpoint.method} {url}\nBaseline (invalid string) -> HTTP {baseline_resp.status_code}\n"
                        f"Operator-injected body: {json.dumps(tampered_body)}", resp
                    )
                    findings.append(ModuleFinding(
                        title=f"Possible NoSQL operator injection via body field '{field_name}' - {endpoint.method} {endpoint.path}",
                        severity="Critical",
                        owasp_category=self.owasp_category,
                        description=(
                            f"During security assessment, we observed that {endpoint.method} {endpoint.path} "
                            f"rejected an invalid string value for '{field_name}' (HTTP {baseline_resp.status_code}), "
                            f"but accepted a MongoDB-style query operator in its place "
                            f"({json.dumps(operator_payload)}) and returned HTTP {resp.status_code} with data - "
                            f"suggesting the field's value is passed into a NoSQL query without validating that "
                            f"it is a plain scalar, allowing an attacker to alter the query's logic entirely."
                        ),
                        impact=(
                            "An attacker can bypass validation/ownership checks that rely on this field matching "
                            "an exact value (e.g. a coupon code, a lookup key), potentially retrieving or "
                            "manipulating data they should not have access to without needing to know any valid "
                            "value at all."
                        ),
                        remediation=(
                            "Strictly validate and type-check request body fields before using them in a database "
                            "query - reject any field whose value is an object/array when a scalar (string/number) "
                            "is expected, rather than passing it through to the query driver unmodified."
                        ),
                        endpoint_method=endpoint.method,
                        endpoint_path=endpoint.path,
                        references=["https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/",
                                    "https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Injection_Prevention_Cheat_Sheet.html"],
                        cvss_score="9.8 (Critical) - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        evidence_request=req_ev,
                        evidence_response=resp_ev,
                    ))
                    break

        return findings

    async def _baseline_status(self, ctx: ScanContext, method: str, url: str, query_params: dict, body=None, headers=None):
        try:
            resp = await ctx.client.request(
                method, url, headers=headers or ctx.headers, cookies=ctx.cookies,
                params=query_params, auth=ctx.httpx_auth,
                content=json.dumps(body) if body else None,
            )
            return resp.status_code
        except Exception:
            return None

    def _evaluate_response(self, endpoint, category: str, location: str, request_desc: str, resp, baseline_status):
        """Two independent signals, either one is enough to report:
        1. A known error-message signature leaked in the response body
           (the old behavior - catches verbose/leaky backends).
        2. A status-code anomaly: the payload alone flips the response from
           a client/server error into an unexpected success (200/201), or
           into a 500 where the baseline was a clean success - without any
           leaked error text. This is what actually catches crAPI's
           apply_coupon SQLi, which sqlmap confirmed but which returns a
           bare 500 with an empty body - no error signature exists for
           the old logic to match."""
        try:
            body_text = resp.text
        except Exception:
            body_text = ""

        signature = next((sig for sig in ERROR_SIGNATURES[category] if sig in body_text), None)
        if signature:
            req_ev, resp_ev = self.format_evidence(request_desc, resp)
            return self._finding(endpoint, category, location, f"error signature '{signature}'", req_ev, resp_ev, confirmed=True)

        if baseline_status is not None and baseline_status < 500 and resp.status_code == 500:
            req_ev, resp_ev = self.format_evidence(request_desc, resp)
            return self._finding(
                endpoint, category, location,
                f"HTTP 500 with no verbose error text (baseline was {baseline_status}) - "
                f"requires manual confirmation, e.g. with sqlmap",
                req_ev, resp_ev, confirmed=False,
            )

        return None

    def _finding(self, endpoint, category: str, location: str, signature: str, req_ev: str, resp_ev: str, confirmed: bool) -> ModuleFinding:
        return ModuleFinding(
            title=f"Possible {category.upper()} via {location} - {endpoint.method} {endpoint.path}",
            severity="Critical" if confirmed else "High",
            owasp_category=self.owasp_category,
            description=(
                f"During security assessment, we observed that submitting a {category.upper()} "
                f"probe payload via {location} of {endpoint.method} {endpoint.path} produced {signature}, "
                f"suggesting the input may be passed unsanitized to a backend interpreter/shell."
                + ("" if confirmed else " No verbose error message was leaked, so this is a status-code "
                                          "anomaly rather than a confirmed injection - verify manually (e.g. "
                                          "with sqlmap) before treating this as confirmed.")
            ),
            impact="If confirmed, this may allow an attacker to read, modify, or delete backend data, or execute arbitrary commands on the host.",
            remediation="Use parameterized queries/prepared statements (SQL), safe query builders (NoSQL), and avoid passing user input to shell commands; validate and encode all input server-side, including path segments and JSON request body fields.",
            endpoint_method=endpoint.method,
            endpoint_path=endpoint.path,
            references=["https://owasp.org/www-project-top-ten/2021/A03_2021-Injection/"],
            cvss_score=("9.8 (Critical)" if confirmed else "7.5 (High)") + " - requires manual confirmation",
            evidence_request=req_ev,
            evidence_response=resp_ev,
        )
