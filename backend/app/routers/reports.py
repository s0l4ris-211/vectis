from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session
from pydantic import BaseModel

from ..database import get_db
from ..models import Scan, Target, Finding, User, IntegrationSettings, ReportRequest
from ..rbac import require_permission
from ..audit import log_action
from ..reporting.html_report import generate_html_report
from ..reporting.pdf_report import generate_pdf_report
from ..reporting.xml_report import generate_xml_report
from ..reporting.defectdojo_client import push_to_defectdojo

router = APIRouter(prefix="/reports", tags=["reports"])


def _load(scan_id: str, db: Session):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(404, "Scan not found")
    target = db.query(Target).filter(Target.id == scan.target_id).first()
    findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    return scan, target, findings


def _audit_download(db: Session, user: User, request: Request, scan, target, fmt: str):
    """Every report export is recorded so admins can see who pulled what."""
    log_action(
        db, user, "report.download", "scan", scan.id,
        {"format": fmt, "scan": scan.name, "target": target.name if target else ""},
        request=request,
    )
    db.commit()


def _rr_out(r: ReportRequest) -> dict:
    iso = lambda dt: (dt.isoformat() + "Z") if dt else ""
    return {
        "id": r.id, "requester_email": r.requester_email, "status": r.status,
        "created_at": iso(r.created_at), "closed_at": iso(r.closed_at),
        "closed_by": r.closed_by or "", "admin_comment": r.admin_comment or "",
    }


@router.post("/request-access")
def request_report_access(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("dashboard:read")),
):
    """A user (typically a viewer) asks an administrator for a report.
    Creates a ticket; admins see it in their bell and on the Report Requests page."""
    existing = (
        db.query(ReportRequest)
        .filter(ReportRequest.requester_email == user.email, ReportRequest.status == "open")
        .first()
    )
    if existing:                     # one open ticket per user - no duplicate spam
        return {"status": "already_open", "request": _rr_out(existing)}
    rr = ReportRequest(requester_email=user.email)
    db.add(rr)
    db.flush()
    log_action(db, user, "report.access_request", "report_request", rr.id,
               {"role": str(getattr(user.role, "value", user.role))}, request=request)
    db.commit()
    return {"status": "requested", "request": _rr_out(rr)}


@router.get("/requests/mine")
def my_report_requests(
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("dashboard:read")),
):
    rows = (
        db.query(ReportRequest).filter(ReportRequest.requester_email == user.email)
        .order_by(ReportRequest.created_at.desc()).limit(5).all()
    )
    return [_rr_out(r) for r in rows]


@router.get("/requests")
def list_report_requests(
    status: Optional[str] = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("report_requests:manage")),
):
    q = db.query(ReportRequest)
    if status in ("open", "closed"):
        q = q.filter(ReportRequest.status == status)
    return [_rr_out(r) for r in q.order_by(ReportRequest.created_at.desc()).limit(500).all()]


class CloseRequestBody(BaseModel):
    comment: str


@router.post("/requests/{request_id}/close")
def close_report_request(
    request_id: str,
    body: CloseRequestBody,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("report_requests:manage")),
):
    comment = (body.comment or "").strip()
    if not comment:
        raise HTTPException(400, "A comment is required (e.g. how/where the report was sent).")
    if len(comment) > 1000:
        raise HTTPException(400, "Comment is too long (max 1000 characters).")
    rr = db.query(ReportRequest).filter(ReportRequest.id == request_id).first()
    if not rr:
        raise HTTPException(404, "Request not found")
    if rr.status == "closed":
        raise HTTPException(400, "This request is already closed")
    rr.status = "closed"
    rr.closed_at = datetime.utcnow()
    rr.closed_by = user.email
    rr.admin_comment = comment
    log_action(db, user, "report.request_closed", "report_request", rr.id,
               {"requester": rr.requester_email, "comment": comment}, request=request)
    db.commit()
    return _rr_out(rr)


@router.get("/{scan_id}/html")
def report_html(scan_id: str, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("reports:read"))):
    scan, target, findings = _load(scan_id, db)
    _audit_download(db, user, request, scan, target, "html")
    html = generate_html_report(scan, target, findings)
    return Response(content=html, media_type="text/html")


@router.get("/{scan_id}/pdf")
def report_pdf(scan_id: str, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("reports:read"))):
    scan, target, findings = _load(scan_id, db)
    _audit_download(db, user, request, scan, target, "pdf")
    pdf_bytes = generate_pdf_report(scan, target, findings)
    return Response(
        content=pdf_bytes, media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="report-{scan_id}.pdf"'},
    )


@router.get("/{scan_id}/xml")
def report_xml(scan_id: str, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("reports:read"))):
    scan, target, findings = _load(scan_id, db)
    _audit_download(db, user, request, scan, target, "xml")
    xml = generate_xml_report(scan, target, findings)
    return Response(content=xml, media_type="application/xml")


class DefectDojoPushRequest(BaseModel):
    defectdojo_url: str = ""
    api_key: str = ""
    engagement_id: int | None = None
    verify_tls: bool = True


@router.post("/{scan_id}/push-defectdojo")
async def push_scan_to_defectdojo(scan_id: str, payload: DefectDojoPushRequest, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("reports:push"))):
    scan, target, findings = _load(scan_id, db)
    if not findings:
        raise HTTPException(400, "No findings to push")

    # Fall back to stored integration settings for any field left blank,
    # so the UI doesn't need the API key re-entered on every push.
    saved = db.query(IntegrationSettings).filter(IntegrationSettings.id == "default").first()
    url = payload.defectdojo_url or (saved.defectdojo_url if saved else "")
    api_key = payload.api_key or (saved.defectdojo_api_key if saved else "")
    engagement_id = payload.engagement_id or (saved.defectdojo_engagement_id if saved else None)
    verify_tls = payload.verify_tls if payload.verify_tls is not None else (saved.defectdojo_verify_tls if saved else True)

    if not url or not api_key or not engagement_id:
        raise HTTPException(400, "DefectDojo URL, API key, and engagement ID are required (set them once under Settings, or pass them directly)")

    try:
        result = await push_to_defectdojo(url, api_key, engagement_id, findings, verify_tls)
    except Exception as e:
        raise HTTPException(502, f"DefectDojo push failed: {e}")
    log_action(db, user, "report.push_defectdojo", "scan", scan_id, {"engagement_id": engagement_id, "finding_count": len(findings)}, request=request)
    db.commit()
    return {"status": "ok", "defectdojo_response": result}
