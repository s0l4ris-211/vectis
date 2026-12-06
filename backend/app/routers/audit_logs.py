from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
import io, json
from datetime import datetime, timedelta
from fastapi import Request
from fastapi.responses import Response
from ..audit import log_action
from typing import Optional

from ..database import get_db
from ..models import AuditLog, User
from ..rbac import require_permission

router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get("")
def list_audit_logs(
    action: Optional[str] = None,
    user_email: Optional[str] = None,
    resource_type: Optional[str] = None,
    limit: int = 200,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("audit_log:read")),
):
    q = db.query(AuditLog)
    if action:
        q = q.filter(AuditLog.action == action)
    if user_email:
        q = q.filter(AuditLog.user_email == user_email)
    if resource_type:
        q = q.filter(AuditLog.resource_type == resource_type)
    rows = q.order_by(AuditLog.created_at.desc()).limit(min(limit, 1000)).all()
    return [
        {
            "id": r.id, "user_email": r.user_email, "action": r.action,
            "resource_type": r.resource_type, "resource_id": r.resource_id,
            "details": r.details, "ip_address": r.ip_address, "status": r.status,
            "created_at": r.created_at.isoformat() if r.created_at else "",
        }
        for r in rows
    ]


def _iso_utc(dt):
    # created_at is stored as naive UTC; the trailing Z lets browsers convert correctly.
    return (dt.isoformat() + "Z") if dt else ""


@router.get("/paged")
def list_audit_logs_paged(
    page: int = 1,
    page_size: int = 10,
    action: Optional[str] = None,
    user_email: Optional[str] = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("audit_log:read")),
):
    """Server-side pagination: newest entries first, `page_size` rows per page."""
    page_size = max(1, min(page_size, 100))
    q = db.query(AuditLog)
    if action:
        q = q.filter(AuditLog.action.ilike(f"%{action.strip()}%"))
    if user_email:
        q = q.filter(func.lower(AuditLog.user_email) == user_email.strip().lower())
    total = q.count()
    pages = max(1, -(-total // page_size))
    page = max(1, min(page, pages))
    rows = (
        q.order_by(AuditLog.created_at.desc(), AuditLog.id)
        .offset((page - 1) * page_size).limit(page_size).all()
    )
    return {
        "items": [
            {
                "id": r.id, "user_email": r.user_email, "action": r.action,
                "resource_type": r.resource_type, "resource_id": r.resource_id,
                "details": r.details, "ip_address": r.ip_address, "status": r.status,
                "created_at": _iso_utc(r.created_at),
            }
            for r in rows
        ],
        "total": total, "page": page, "page_size": page_size, "pages": pages,
    }


@router.get("/export")
def export_audit_logs_xlsx(
    request: Request,
    action: Optional[str] = None,
    tz_offset: int = 0,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("audit_log:read")),
):
    """Download the audit log as an Excel file (all rows matching the filter, newest first).

    tz_offset is the browser's Date.getTimezoneOffset() in minutes, so the
    Date & Time column matches what the admin sees on screen.
    """
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment

    q = db.query(AuditLog)
    if action:
        q = q.filter(AuditLog.action.ilike(f"%{action.strip()}%"))
    rows = q.order_by(AuditLog.created_at.desc(), AuditLog.id).limit(50000).all()

    tz_offset = max(-840, min(840, tz_offset))
    sign = "-" if tz_offset > 0 else "+"
    label = f"UTC{sign}{abs(tz_offset) // 60:02d}:{abs(tz_offset) % 60:02d}"

    wb = Workbook()
    ws = wb.active
    ws.title = "Audit Log"
    headers = ["ID", "Action", "User", "Status", "IP Address", f"Date & Time ({label})",
               "Resource Type", "Resource ID", "Description"]
    ws.append(headers)
    for r in rows:
        local = (r.created_at - timedelta(minutes=tz_offset)) if r.created_at else None
        ws.append([
            r.id, r.action, r.user_email or "", r.status or "", r.ip_address or "",
            local.strftime("%Y-%m-%d %H:%M:%S") if local else "",
            r.resource_type or "", r.resource_id or "",
            json.dumps(r.details, ensure_ascii=False) if r.details else "",
        ])

    head_fill = PatternFill("solid", fgColor="1E1B4B")
    for c in ws[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = head_fill
        c.alignment = Alignment(vertical="center")
    for col, width in zip("ABCDEFGHI", (38, 24, 28, 10, 16, 24, 14, 38, 80)):
        ws.column_dimensions[col].width = width
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions

    buf = io.BytesIO()
    wb.save(buf)

    log_action(db, user, "audit_log.export", "audit_log", "",
               {"rows": len(rows), "filter": action or ""}, request=request)
    db.commit()

    fname = f"audit-log-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.xlsx"
    return Response(
        content=buf.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )
