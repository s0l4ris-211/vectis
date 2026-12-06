import time
from typing import List
from .base import ScanModule, ScanContext, ModuleFinding

# Proves "no reasonable size cap exists" without sending something as extreme as the 60 MB
# DVAPI's own walkthrough uses - large enough that no sane API would accept it unchecked,
# small enough to keep scan time/bandwidth reasonable. A small control upload establishes
# that the endpoint works normally at all, so a target that's simply broken/always-errors
# for uploads isn't misreported as "no size limit".
CONTROL_SIZE_BYTES = 20 * 1024          # 20 KB - should always be fine
PROBE_SIZE_BYTES = 15 * 1024 * 1024     # 15 MB - comfortably over typical API upload limits


def _dummy_file(size: int, name: str) -> bytes:
    return (b"A" * size)


class UnrestrictedUploadModule(ScanModule):
    """API4:2023 Unrestricted Resource Consumption, specifically for file uploads: no
    module previously tested upload SIZE limits at all (the importer didn't even capture
    multipart/form-data body shapes until this was added - see scanner/importer.py), so an
    endpoint that accepts arbitrarily large files went completely untested, even though it's
    one of the most common, most impactful instances of this OWASP category in practice
    (DVAPI's own Challenge 4 is exactly this: an unbounded profile-picture upload)."""

    key = "resource_consumption"
    name = "Unrestricted Resource Consumption (File Upload)"
    owasp_category = "API4:2023 Unrestricted Resource Consumption"

    async def run(self, ctx: ScanContext, endpoint) -> List[ModuleFinding]:
        if endpoint.method not in ("POST", "PUT", "PATCH"):
            return []

        meta = self.body_meta(endpoint.request_body_schema)
        file_fields = meta.get("file_fields") or []
        if meta.get("mode") != "formdata" or not file_fields:
            return []  # this endpoint's body isn't a file upload at all

        url = self.build_url(ctx.base_url, endpoint.path)
        other_fields = {k: v for k, v in self.build_sample_body(endpoint.request_body_schema).items()}
        field_name = file_fields[0]  # one probe is enough to make the point; avoid request bloat

        control_files = {field_name: ("control.jpg", _dummy_file(CONTROL_SIZE_BYTES, "control.jpg"), "image/jpeg")}
        try:
            control_resp = await ctx.client.request(
                endpoint.method, url, headers=ctx.headers, cookies=ctx.cookies,
                params=ctx.query_params, auth=ctx.httpx_auth,
                data=other_fields or None, files=control_files,
            )
        except Exception:
            return []  # can't even establish a working baseline - don't guess

        if control_resp.status_code not in (200, 201):
            return []  # uploads aren't accepted at all here (auth issue, wrong field name, etc.)

        probe_files = {field_name: ("probe.jpg", _dummy_file(PROBE_SIZE_BYTES, "probe.jpg"), "image/jpeg")}
        start = time.monotonic()
        try:
            probe_resp = await ctx.client.request(
                endpoint.method, url, headers=ctx.headers, cookies=ctx.cookies,
                params=ctx.query_params, auth=ctx.httpx_auth,
                data=other_fields or None, files=probe_files,
            )
        except Exception:
            return []  # timed out / connection dropped on the large upload - inconclusive, not a finding
        elapsed_s = time.monotonic() - start

        if probe_resp.status_code not in (200, 201):
            return []  # rejected (413 Payload Too Large or similar) - working as intended

        size_mb = PROBE_SIZE_BYTES / (1024 * 1024)
        req_ev, resp_ev = self.format_evidence(
            f"{endpoint.method} {url}\n(multipart/form-data, field '{field_name}', {size_mb:.0f} MB file)",
            probe_resp,
        )
        return [ModuleFinding(
            title=f"No file size limit enforced on {endpoint.method} {endpoint.path}",
            severity="Medium",
            owasp_category=self.owasp_category,
            description=(
                f"During security assessment, we observed that {endpoint.method} {endpoint.path} "
                f"accepted a {size_mb:.0f} MB file upload in the '{field_name}' field (HTTP "
                f"{probe_resp.status_code}) in {elapsed_s:.1f}s, the same outcome as a {CONTROL_SIZE_BYTES // 1024} KB "
                f"control upload. No server-side maximum file size appears to be enforced before "
                f"the file is accepted."
            ),
            impact=(
                "An attacker can repeatedly upload very large files to exhaust server disk, memory, "
                "or bandwidth, degrading or denying service to legitimate users (Layer 7 / storage "
                "DoS). This probe used a 15 MB file to make the point without actually exhausting "
                "resources - a real attacker is not limited to that size."
            ),
            remediation=(
                "Enforce a maximum upload size at the web server/gateway level (e.g. nginx "
                "client_max_body_size, a reverse proxy limit) AND in application middleware, "
                "rejecting oversized uploads before the full file is read into memory/disk. Also "
                "validate file type/content, not just extension."
            ),
            endpoint_method=endpoint.method,
            endpoint_path=endpoint.path,
            references=["https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"],
            cvss_score="6.5 (Medium) - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H",
            evidence_request=req_ev,
            evidence_response=resp_ev,
        )]
