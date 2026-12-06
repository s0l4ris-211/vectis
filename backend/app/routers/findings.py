from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Finding, User
from ..schemas import FindingOut, FindingUpdate
from ..rbac import require_permission
from ..audit import log_action

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("", response_model=list[FindingOut], summary="List findings", description="Filter by scan, severity, and/or triage status.")
def list_findings(
    scan_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("findings:read")),
):
    q = db.query(Finding)
    if scan_id:
        q = q.filter(Finding.scan_id == scan_id)
    if severity:
        q = q.filter(Finding.severity == severity)
    if status:
        q = q.filter(Finding.status == status)
    return q.order_by(Finding.created_at.desc()).all()


@router.patch("/{finding_id}", response_model=FindingOut, summary="Triage a finding", description="Update severity and/or status (open/accepted_risk/false_positive/fixed).")
def update_finding(finding_id: str, payload: FindingUpdate, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("findings:write"))):
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(404, "Finding not found")
    if payload.status is not None:
        finding.status = payload.status
    if payload.severity is not None:
        finding.severity = payload.severity
    log_action(db, user, "finding.update", "finding", finding_id, {"status": payload.status, "severity": payload.severity}, request=request)
    db.commit()
    db.refresh(finding)
    return finding


@router.delete("", summary="Delete findings (by scan_id or all)")
def delete_findings(
    scan_id: str | None = None,
    request: Request = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("findings:write")),
):
    """Delete findings for a specific scan (scan_id param) or all findings (omit param).
    Used by the frontend 'Clear findings' button."""
    q = db.query(Finding)
    if scan_id:
        q = q.filter(Finding.scan_id == scan_id)
    count = q.count()
    q.delete(synchronize_session=False)
    log_action(db, user, "finding.delete_bulk", "finding", scan_id or "all", {"count": count}, request=request)
    db.commit()
    return {"deleted": count}
