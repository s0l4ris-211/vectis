"""
Pushes findings into DefectDojo via its REST API, using the built-in
"Generic Findings Import" scan type so no custom DefectDojo parser plugin
is required. Works fully offline against an internal DefectDojo instance -
only outbound call is to the DefectDojo URL you configure (your UAT
instance), nothing external.

DefectDojo API docs (for reference when you have connectivity):
https://<your-defectdojo-host>/api/v2/doc/
"""
from typing import List
import json
import httpx

from ..models import Finding


SEVERITY_MAP = {
    "Critical": "Critical",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Informational": "Info",
}


def build_generic_findings_payload(findings: List[Finding]) -> dict:
    """DefectDojo's 'Generic Findings Import' scan type expects a JSON
    document shaped like this."""
    return {
        "findings": [
            {
                "title": f.title,
                "description": f"{f.description}\n\nEndpoint: {f.endpoint_method} {f.endpoint_path}",
                "severity": SEVERITY_MAP.get(f.severity.value if hasattr(f.severity, "value") else f.severity, "Info"),
                "mitigation": f.remediation,
                "impact": f.impact,
                "references": "\n".join(f.references or []),
                "cwe": 0,
                "active": True,
                "verified": False,
                "false_p": False,
                "duplicate": False,
                "out_of_scope": False,
                "steps_to_reproduce": f.evidence_request,
            }
            for f in findings
        ]
    }


async def push_to_defectdojo(
    defectdojo_url: str,
    api_key: str,
    engagement_id: int,
    findings: List[Finding],
    verify_tls: bool = True,
) -> dict:
    """
    Uploads findings to DefectDojo using the 'Generic Findings Import' scan
    type against POST /api/v2/import-scan/.
    """
    payload = build_generic_findings_payload(findings)
    file_content = json.dumps(payload).encode("utf-8")

    data = {
        "engagement": str(engagement_id),
        "scan_type": "Generic Findings Import",
        "active": "true",
        "verified": "false",
        "close_old_findings": "false",
    }
    files = {"file": ("apisec-dast-findings.json", file_content, "application/json")}
    headers = {"Authorization": f"Token {api_key}"}

    url = defectdojo_url.rstrip("/") + "/api/v2/import-scan/"
    async with httpx.AsyncClient(timeout=30, verify=verify_tls) as client:
        resp = await client.post(url, data=data, files=files, headers=headers)
        resp.raise_for_status()
        return resp.json()
