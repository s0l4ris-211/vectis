from typing import Optional
from fastapi import Request
from sqlalchemy.orm import Session
from .models import AuditLog, User


def get_client_ip(request: Optional[Request]) -> str:
    """Prefer X-Forwarded-For (set by the nginx reverse proxy in front of
    this backend) since request.client.host would otherwise just be the
    frontend container's internal IP, not the real caller."""
    if request is None:
        return ""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else ""


def log_action(
    db: Session,
    user: Optional[User],
    action: str,
    resource_type: str = "",
    resource_id: str = "",
    details: Optional[dict] = None,
    request: Optional[Request] = None,
    status: str = "success",
):
    """Writes one audit log row. Best-effort: a logging failure should never
    break the request it's describing. The row is added to the same
    session/transaction as the caller, so it commits or rolls back together
    with the surrounding request - callers still need to db.commit()."""
    entry = AuditLog(
        user_email=user.email if user else "",
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id else "",
        details=details or {},
        ip_address=get_client_ip(request),
        status=status,
    )
    db.add(entry)
