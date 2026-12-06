import json
import time
from typing import List, Optional
from .base import ScanModule, ScanContext, ModuleFinding

URL_PARAM_HINTS = ("url", "uri", "link", "callback", "webhook", "redirect",
                   "endpoint", "target", "src", "image", "avatar", "file",
                   "mechanic_api", "api_url", "service", "host", "server",
                   "proxy", "forward", "fetch", "download")

SSRF_PAYLOADS = [
    "http://169.254.169.254/latest/meta-data/",   # AWS/common cloud metadata
    "http://metadata.google.internal/computeMetadata/v1/",  # GCP metadata
    "http://127.0.0.1:22",
    "http://[::1]:22",                             # IPv6 loopback - sometimes bypasses an IPv4-only filter
    "http://localhost/admin",
]

# A syntactically valid, genuinely-external URL used as a control/baseline - not an attack
# payload. example.com (IANA-reserved) reliably returns 200 with a small, stable page, so
# whatever a real payload returns can be judged against "what a normal accepted URL looks
# like" for this field, instead of against an arbitrary fixed status-code list (which misses
# payloads a naive status check wouldn't expect, and flags endpoints that just happen to 200
# unconditionally for every input, URL or not).
CONTROL_URL = "https://example.com/"
# Markup that shows up when a server actually fetched and embedded/reflected a page's
# content (matches DVAPI's addNoteWithLink, which literally echoes the fetched body back).
_REFLECTED_CONTENT_MARKERS = ("<!doctype", "<html", "<head", "<body", "<title")
_TIMING_MULTIPLIER = 3
_TIMING_ABS_MS = 3000


def _looks_like_reflected_fetch(control_text: str, probe_text: str) -> bool:
    ct, pt = (control_text or "").lower(), (probe_text or "").lower()
    if any(m in pt and m not in ct for m in _REFLECTED_CONTENT_MARKERS):
        return True
    # A large, otherwise-unexplained jump in body size for the SAME field/endpoint is itself
    # suggestive of a fetched page having been embedded in the response.
    return len(pt) - len(ct) >= 200


class SsrfModule(ScanModule):
    key = "ssrf"
    name = "Server Side Request Forgery"
    owasp_category = "API7:2023 Server Side Request Forgery"

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        findings += await self._check_query_params(ctx, endpoint)
        findings += await self._check_body_fields(ctx, endpoint)
        return findings

    async def _timed_request(self, ctx, method, url, headers, cookies, params=None, content=None):
        start = time.monotonic()
        try:
            resp = await ctx.client.request(
                method, url, headers=headers, cookies=cookies,
                params=params if params is not None else ctx.query_params,
                auth=ctx.httpx_auth, content=content,
            )
            return resp, (time.monotonic() - start) * 1000, None
        except Exception as e:
            return None, (time.monotonic() - start) * 1000, e

    def _evaluate(self, endpoint, location: str, control_resp, control_ms: float,
                  probe_results: list) -> Optional[ModuleFinding]:
        """probe_results: list of (payload, resp_or_None, elapsed_ms, exc_or_None, req_desc_fn)."""
        control_ok = control_resp is not None and control_resp.status_code < 500
        control_text = control_resp.text if control_resp is not None else ""

        # 1) High confidence: the response for an internal-range payload reads as real fetched
        # content that the control (benign external URL) response does not contain, or is
        # dramatically larger - the server embedded/reflected what it fetched.
        for payload, resp, elapsed_ms, exc, req_desc in probe_results:
            if resp is None or resp.status_code not in (200, 201, 500) or len(resp.content) == 0:
                continue
            if control_ok and _looks_like_reflected_fetch(control_text, resp.text):
                req_ev, resp_ev = self.format_evidence(req_desc(), resp)
                note = (
                    f"A control request using a benign external URL ({CONTROL_URL}) was used as a "
                    f"baseline; the response to the internal-range payload above contains fetched "
                    f"page content not present in that baseline response, consistent with the "
                    f"server performing and reflecting the result of a server-side fetch."
                )
                return self._finding(endpoint, location, payload, req_ev, resp_ev, "High", note, confirmed=True)

        # 2) Still-direct but weaker evidence: original heuristic (200/201/500 + nonempty),
        # kept as a fallback for cases #1 can't distinguish from the control (e.g. no control
        # response was obtainable at all).
        if not control_ok:
            for payload, resp, elapsed_ms, exc, req_desc in probe_results:
                if resp is not None and resp.status_code in (200, 201, 500) and len(resp.content) > 0:
                    req_ev, resp_ev = self.format_evidence(req_desc(), resp)
                    note = (
                        "Could not obtain a control (benign external URL) response for comparison, "
                        "so this is based on the response status/body alone - please verify manually."
                    )
                    return self._finding(endpoint, location, payload, req_ev, resp_ev, "High", note, confirmed=True)

        # 3) Status-differential: an internal-range payload got a DIFFERENT status than the
        # control got for a normal external URL (e.g. control=200, payload=500, or payload
        # fails fast with a connection error the control didn't have). This catches the common
        # case #1 misses: the server tries the internal address, fails FAST (not slowly - no
        # timeout), and returns a distinct error response or status rather than reflecting
        # recognizable fetched content back. Weaker evidence than #1 (doesn't prove fetched
        # content came back), but still means this field is treated specially when pointed at
        # an internal/link-local address, which a URL the server never tried to reach would not be.
        if control_ok:
            for payload, resp, elapsed_ms, exc, req_desc in probe_results:
                if resp is None or resp.status_code == control_resp.status_code:
                    continue  # no response (covered below) or behaves the same as a normal URL
                req_ev, resp_ev = self.format_evidence(req_desc(), resp)
                note = (
                    f"A control request using a benign external URL ({CONTROL_URL}) returned HTTP "
                    f"{control_resp.status_code}, while this internal-range payload returned a "
                    f"different status (HTTP {resp.status_code}) - the server handled it differently "
                    f"from a normal URL, consistent with having attempted (and failed or been refused "
                    f"on) a connection to it, though the response body alone does not confirm fetched "
                    f"content came back."
                )
                return self._finding(endpoint, location, payload, req_ev, resp_ev, "Medium", note, confirmed=False)

        # 4) Behavioral/timing signal: every internal-range payload timed out or errored at the
        # CONNECTION level (no HTTP response at all) while the control succeeded quickly - a
        # real but weaker signal that needs an out-of-band collaborator to confirm.
        if control_ok and control_ms < _TIMING_ABS_MS:
            slow_or_failed = [
                (payload, elapsed_ms, exc) for payload, resp, elapsed_ms, exc, _ in probe_results
                if exc is not None or elapsed_ms >= max(control_ms * _TIMING_MULTIPLIER, _TIMING_ABS_MS)
            ]
            if slow_or_failed and len(slow_or_failed) == len(probe_results):
                payload, elapsed_ms, exc = slow_or_failed[0]
                outcome = f"failed ({type(exc).__name__}: {exc})" if exc else f"took {elapsed_ms:.0f} ms"
                note = (
                    f"No internal-range payload returned a direct 200/500 with reflected content, but "
                    f"every one of them {outcome} to respond, while the control request (a benign "
                    f"external URL) answered in {control_ms:.0f} ms. This timing difference is "
                    f"consistent with the server attempting - and then hanging or failing on - an "
                    f"outbound connection to an address it cannot normally reach, but is NOT direct "
                    f"proof on its own."
                )
                req_ev = f"{endpoint.method} probe to {payload}"
                resp_ev = f"(no response - {outcome})"
                return self._finding(endpoint, location, payload, req_ev, resp_ev, "Medium", note, confirmed=False)

        return None

    async def _check_query_params(self, ctx, endpoint) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        candidate_params = [
            p for p in (endpoint.parameters or [])
            if any(h in (p.get("name") or "").lower() for h in URL_PARAM_HINTS)
        ]
        if not candidate_params:
            return findings

        url = self.build_url(ctx.base_url, endpoint.path)
        for param in candidate_params:
            pname = param["name"]
            qc = dict(ctx.query_params)
            qc[pname] = CONTROL_URL
            control_resp, control_ms, _ = await self._timed_request(ctx, endpoint.method, url, ctx.headers, ctx.cookies, qc)

            probe_results = []
            for payload in SSRF_PAYLOADS:
                q = dict(ctx.query_params)
                q[pname] = payload
                resp, elapsed_ms, exc = await self._timed_request(ctx, endpoint.method, url, ctx.headers, ctx.cookies, q)
                probe_results.append((payload, resp, elapsed_ms, exc, lambda p=payload: f"{endpoint.method} {url}?{pname}={p}"))

            finding = self._evaluate(endpoint, f"query parameter '{pname}'", control_resp, control_ms, probe_results)
            if finding:
                findings.append(finding)
        return findings

    async def _check_body_fields(self, ctx, endpoint) -> List[ModuleFinding]:
        """Covers crAPI's Challenge 11 (mechanic_api body field) and DVAPI's
        addNoteWithLink ('url' body field) - a URL-like value fetched server-side
        without validation, a classic SSRF that query-parameter-only scanning misses."""
        findings: List[ModuleFinding] = []
        if endpoint.method not in ("POST", "PUT", "PATCH"):
            return findings

        base_body = self.build_sample_body(endpoint.request_body_schema)
        url_fields = [
            name for name in base_body.keys()
            if any(h in name.lower() for h in URL_PARAM_HINTS)
        ]
        if not url_fields:
            return findings

        url = self.build_url(ctx.base_url, endpoint.path)
        headers = dict(ctx.headers)
        headers["Content-Type"] = "application/json"

        for field_name in url_fields:
            control_body = dict(base_body)
            control_body[field_name] = CONTROL_URL
            control_resp, control_ms, _ = await self._timed_request(
                ctx, endpoint.method, url, headers, ctx.cookies, content=json.dumps(control_body)
            )

            probe_results = []
            for payload in SSRF_PAYLOADS:
                tampered = dict(base_body)
                tampered[field_name] = payload
                resp, elapsed_ms, exc = await self._timed_request(
                    ctx, endpoint.method, url, headers, ctx.cookies, content=json.dumps(tampered)
                )
                probe_results.append((payload, resp, elapsed_ms, exc, lambda t=tampered: f"{endpoint.method} {url}\nBody: {json.dumps(t)}"))

            finding = self._evaluate(endpoint, f"body field '{field_name}'", control_resp, control_ms, probe_results)
            if finding:
                findings.append(finding)
        return findings

    def _finding(self, endpoint, location: str, payload: str, req_ev: str, resp_ev: str,
                 severity: str, note: str, confirmed: bool) -> ModuleFinding:
        confirmation_note = (
            "Requires manual verification with an out-of-band collaborator to confirm the "
            "backend issued the outbound request and to characterize the impact." if confirmed else
            "This is a behavioral indicator, not direct proof - confirm with an out-of-band "
            "collaborator (e.g. Burp Collaborator) before reporting this as confirmed."
        )
        return ModuleFinding(
            title=f"{'Potential' if confirmed else 'Possible'} SSRF via {location} on {endpoint.method} {endpoint.path}",
            severity=severity,
            owasp_category=self.owasp_category,
            description=(
                f"During security assessment, we observed that {location} on "
                f"{endpoint.method} {endpoint.path} accepted an internal/link-local "
                f"URL ({payload}). {note} {confirmation_note}"
            ),
            impact=(
                "If confirmed, an attacker can use the API as a proxy to reach "
                "internal-only services, cloud metadata endpoints (e.g. AWS IMDSv1), "
                "or bypass network segmentation controls."
            ),
            remediation=(
                "Validate and allow-list destination hosts/schemes for all "
                "server-side outbound requests. Block requests to RFC1918/link-local "
                "ranges. Disable HTTP redirects on these calls. This applies equally "
                "to URL-like values in request body fields, not only query parameters."
            ),
            endpoint_method=endpoint.method,
            endpoint_path=endpoint.path,
            references=["https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/"],
            cvss_score="8.6 (High) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N (pending manual confirmation)",
            evidence_request=req_ev,
            evidence_response=resp_ev,
        )
