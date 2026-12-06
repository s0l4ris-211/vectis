import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import Optional

from ..database import get_db
from ..models import IntegrationSettings, User, Scan, Finding
from ..rbac import require_permission
from ..audit import log_action

router = APIRouter(prefix="/integrations", tags=["integrations"])


class DefectDojoSettingsIn(BaseModel):
    defectdojo_url: str = ""
    defectdojo_api_key: str = ""
    defectdojo_engagement_id: Optional[int] = None
    defectdojo_verify_tls: bool = True
    defectdojo_auto_sync: bool = False


class DefectDojoSettingsOut(BaseModel):
    defectdojo_url: str = ""
    defectdojo_engagement_id: Optional[int] = None
    defectdojo_verify_tls: bool = True
    defectdojo_auto_sync: bool = False
    defectdojo_api_key_configured: bool = False


def _settings_response(row: IntegrationSettings) -> dict:
    return {
        "defectdojo_url": row.defectdojo_url or "",
        "defectdojo_engagement_id": row.defectdojo_engagement_id,
        "defectdojo_verify_tls": row.defectdojo_verify_tls,
        "defectdojo_auto_sync": row.defectdojo_auto_sync,
        "defectdojo_api_key_configured": bool(row.defectdojo_api_key),
    }


def _get_or_create(db: Session) -> IntegrationSettings:
    row = db.query(IntegrationSettings).filter(IntegrationSettings.id == "default").first()
    if not row:
        row = IntegrationSettings(id="default")
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


@router.get("/defectdojo", response_model=DefectDojoSettingsOut)
def get_defectdojo_settings(db: Session = Depends(get_db), user: User = Depends(require_permission("settings:manage"))):
    return _settings_response(_get_or_create(db))


@router.put("/defectdojo", response_model=DefectDojoSettingsOut)
def set_defectdojo_settings(payload: DefectDojoSettingsIn, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("settings:manage"))):
    row = _get_or_create(db)
    for field, value in payload.model_dump().items():
        if field == "defectdojo_api_key" and not value:
            continue
        setattr(row, field, value)
    log_action(db, user, "settings.update_defectdojo", "integration_settings", "default",
               {"defectdojo_url": payload.defectdojo_url, "auto_sync": payload.defectdojo_auto_sync}, request=request)
    db.commit()
    db.refresh(row)
    return _settings_response(row)


@router.post("/defectdojo/test")
def test_defectdojo_connection(db: Session = Depends(get_db), user: User = Depends(require_permission("settings:manage"))):
    """Test connectivity to the configured DefectDojo instance."""
    settings = _get_or_create(db)
    if not settings.defectdojo_url or not settings.defectdojo_api_key:
        raise HTTPException(400, "DefectDojo URL and API key must be configured first.")
    try:
        resp = httpx.get(
            f"{settings.defectdojo_url.rstrip('/')}/api/v2/users/?limit=1",
            headers={"Authorization": f"Token {settings.defectdojo_api_key}"},
            verify=settings.defectdojo_verify_tls,
            timeout=10,
        )
        if resp.status_code == 200:
            return {"ok": True, "message": "Connection successful."}
        raise HTTPException(resp.status_code, f"DefectDojo returned HTTP {resp.status_code}")
    except httpx.RequestError as e:
        raise HTTPException(503, f"Could not reach DefectDojo: {e}")


async def push_scan_to_defectdojo(scan_id: str, db: Session) -> dict:
    """Push a completed scan's findings to DefectDojo.
    Called automatically after scan completion when auto_sync is enabled,
    or manually via the POST /integrations/defectdojo/push/{scan_id} endpoint."""
    settings = _get_or_create(db)
    if not settings.defectdojo_url or not settings.defectdojo_api_key:
        return {"ok": False, "error": "DefectDojo not configured"}

    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        return {"ok": False, "error": "Scan not found"}

    findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    if not findings:
        return {"ok": True, "pushed": 0, "message": "No findings to push"}

    base = settings.defectdojo_url.rstrip("/")
    headers = {
        "Authorization": f"Token {settings.defectdojo_api_key}",
        "Content-Type": "application/json",
    }

    pushed = 0
    errors = []
    async with httpx.AsyncClient(verify=settings.defectdojo_verify_tls, timeout=30) as client:
        for f in findings:
            sev_map = {"Critical": "Critical", "High": "High", "Medium": "Medium", "Low": "Low", "Informational": "Info"}
            payload = {
                "title": f.title,
                "description": f"{f.description}\n\nImpact: {f.impact}\n\nRemediation: {f.remediation}",
                "severity": sev_map.get(f.severity, "Info"),
                "cwe": 0,
                "cvssv3": f.cvss_score or "",
                "url": f"{scan.target.base_url if hasattr(scan, 'target') else ''}{f.endpoint_path}",
                "active": True,
                "verified": False,
                "false_p": False,
                "duplicate": False,
                "out_of_scope": False,
                "mitigated": False,
                "numerical_severity": "S0",
                "references": "\n".join(f.references or []),
                "tags": [f.owasp_category or "API Security"],
            }
            if settings.defectdojo_engagement_id:
                payload["engagement"] = settings.defectdojo_engagement_id

            try:
                r = await client.post(f"{base}/api/v2/findings/", headers=headers, json=payload)
                if r.status_code in (200, 201):
                    pushed += 1
                else:
                    errors.append(f"{f.title[:40]}: HTTP {r.status_code}")
            except Exception as e:
                errors.append(str(e)[:80])

    return {"ok": True, "pushed": pushed, "errors": errors}


@router.post("/defectdojo/push/{scan_id}")
async def push_findings(scan_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("findings:read"))):
    result = await push_scan_to_defectdojo(scan_id, db)
    if not result.get("ok"):
        raise HTTPException(400, result.get("error", "Push failed"))
    return result
