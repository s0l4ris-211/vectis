"""
Permission model: every permission is a "resource:action" string, e.g.
"targets:write" or "scans:run". Three built-in roles (admin/tester/viewer)
map to fixed permission sets below. A user with role=custom instead points
at a CustomRole row whose `permissions` list is admin-editable - this is
what lets an org define roles narrower or shaped differently than the three
presets (mirrors "custom roles" in most enterprise tools' RBAC).
"""
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .database import get_db
from .models import User, UserRole, CustomRole
from .security import get_current_user
from .audit import log_action

ALL_PERMISSIONS = [
    "targets:read", "targets:write",
    "import:write",
    "scans:read", "scans:run",
    "test_suites:read", "test_suites:write",
    "findings:read", "findings:write",
    "reports:read", "reports:push",
    "dashboard:read",
    "manual:run",
    "settings:manage",
    "users:manage",
    "roles:manage",
    "audit_log:read",
    "report_requests:manage",
]

BUILTIN_ROLE_PERMISSIONS = {
    UserRole.admin: set(ALL_PERMISSIONS),
    UserRole.tester: {
        "targets:read", "targets:write", "import:write",
        "scans:read", "scans:run",
        "test_suites:read", "test_suites:write",
        "findings:read", "findings:write",
        "reports:read", "reports:push",
        "dashboard:read", "manual:run",
    },
    UserRole.viewer: {
        "targets:read", "scans:read", "test_suites:read",
        "findings:read", "reports:read", "dashboard:read",
    },
}


def resolve_permissions(user: User, db: Session) -> set:
    if user.role == UserRole.custom:
        if not user.custom_role_id:
            return set()
        custom_role = db.query(CustomRole).filter(CustomRole.id == user.custom_role_id).first()
        return set(custom_role.permissions) if custom_role else set()
    return BUILTIN_ROLE_PERMISSIONS.get(user.role, set())


def require_permission(permission: str):
    def checker(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> User:
        if permission not in resolve_permissions(user, db):
            log_action(
                db, user, "permission.denied", resource_type="", resource_id="",
                details={"permission": permission, "path": str(request.url.path)},
                request=request, status="denied",
            )
            db.commit()
            raise HTTPException(status_code=403, detail=f"Missing required permission: {permission}")
        return user
    return checker
