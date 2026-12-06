from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import List, Optional

from ..database import get_db
from ..models import CustomRole, User
from ..rbac import require_permission, ALL_PERMISSIONS
from ..audit import log_action

router = APIRouter(prefix="/roles", tags=["user-management"])


class CustomRoleCreate(BaseModel):
    name: str
    description: Optional[str] = ""
    permissions: List[str]


class CustomRoleOut(BaseModel):
    id: str
    name: str
    description: str
    permissions: List[str]
    created_at: str

    class Config:
        from_attributes = True


@router.get("/permissions")
def list_available_permissions(user: User = Depends(require_permission("roles:manage"))):
    """The full catalog of permission strings a custom role can be built
    from - the frontend renders this as a checklist."""
    return {"permissions": ALL_PERMISSIONS}


@router.get("", response_model=List[CustomRoleOut])
def list_roles(db: Session = Depends(get_db), user: User = Depends(require_permission("roles:manage"))):
    return db.query(CustomRole).order_by(CustomRole.created_at).all()


@router.post("", response_model=CustomRoleOut)
def create_role(payload: CustomRoleCreate, request: Request, db: Session = Depends(get_db), current: User = Depends(require_permission("roles:manage"))):
    invalid = [p for p in payload.permissions if p not in ALL_PERMISSIONS]
    if invalid:
        raise HTTPException(400, f"Unknown permission(s): {invalid}")
    role = CustomRole(name=payload.name, description=payload.description or "", permissions=payload.permissions)
    db.add(role)
    log_action(db, current, "role.create", "custom_role", role.id, {"name": payload.name, "permissions": payload.permissions}, request=request)
    db.commit()
    db.refresh(role)
    return role


@router.delete("/{role_id}")
def delete_role(role_id: str, request: Request, db: Session = Depends(get_db), current: User = Depends(require_permission("roles:manage"))):
    role = db.query(CustomRole).filter(CustomRole.id == role_id).first()
    if not role:
        raise HTTPException(404, "Role not found")
    db.delete(role)
    log_action(db, current, "role.delete", "custom_role", role_id, {"name": role.name}, request=request)
    db.commit()
    return {"deleted": True}
