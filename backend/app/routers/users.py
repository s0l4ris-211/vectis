from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from pydantic import BaseModel, EmailStr
from typing import Optional, List

from ..database import get_db
from ..models import User, UserRole, CustomRole
from ..security import hash_password, get_current_user
from ..rbac import require_permission, resolve_permissions
from ..audit import log_action

router = APIRouter(prefix="/users", tags=["user-management"])


class UserCreate(BaseModel):
    email: EmailStr
    password: str
    role: str = "tester"          # admin | tester | viewer | custom
    custom_role_id: Optional[str] = None


class UserRoleUpdate(BaseModel):
    role: str
    custom_role_id: Optional[str] = None


class UserOut(BaseModel):
    id: str
    email: str
    role: str
    custom_role_id: Optional[str] = None
    created_at: str
    permissions: List[str] = []

    class Config:
        from_attributes = True


def _to_out(user: User, db: Session) -> dict:
    return {
        "id": user.id, "email": user.email, "role": user.role.value,
        "custom_role_id": user.custom_role_id,
        "created_at": user.created_at.isoformat() if user.created_at else "",
        "permissions": sorted(resolve_permissions(user, db)),
    }


@router.get("/me", response_model=UserOut)
def get_me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Any authenticated user can see their own role/permissions - used by
    the frontend to decide what to show without needing users:manage."""
    return _to_out(user, db)


@router.get("", response_model=List[UserOut])
def list_users(db: Session = Depends(get_db), user: User = Depends(require_permission("users:manage"))):
    return [_to_out(u, db) for u in db.query(User).order_by(User.created_at).all()]


@router.post("", response_model=UserOut)
def create_user(payload: UserCreate, request: Request, db: Session = Depends(get_db), current: User = Depends(require_permission("users:manage"))):
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(400, "A user with that email already exists")
    if payload.role not in [r.value for r in UserRole]:
        raise HTTPException(400, f"Invalid role. Choose from: {[r.value for r in UserRole]}")
    if payload.role == "custom" and not payload.custom_role_id:
        raise HTTPException(400, "custom_role_id is required when role is 'custom'")

    new_user = User(
        email=payload.email,
        hashed_password=hash_password(payload.password),
        role=UserRole(payload.role),
        custom_role_id=payload.custom_role_id,
    )
    db.add(new_user)
    log_action(db, current, "user.create", "user", new_user.id, {"email": payload.email, "role": payload.role}, request=request)
    db.commit()
    db.refresh(new_user)
    return _to_out(new_user, db)


@router.patch("/{user_id}/role", response_model=UserOut)
def update_user_role(user_id: str, payload: UserRoleUpdate, request: Request, db: Session = Depends(get_db), current: User = Depends(require_permission("users:manage"))):
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(404, "User not found")
    if payload.role not in [r.value for r in UserRole]:
        raise HTTPException(400, f"Invalid role. Choose from: {[r.value for r in UserRole]}")
    if payload.role == "custom" and not payload.custom_role_id:
        raise HTTPException(400, "custom_role_id is required when role is 'custom'")

    target.role = UserRole(payload.role)
    target.custom_role_id = payload.custom_role_id if payload.role == "custom" else None
    log_action(db, current, "user.update_role", "user", target.id, {"new_role": payload.role}, request=request)
    db.commit()
    db.refresh(target)
    return _to_out(target, db)


@router.delete("/{user_id}")
def delete_user(user_id: str, request: Request, db: Session = Depends(get_db), current: User = Depends(require_permission("users:manage"))):
    if user_id == current.id:
        raise HTTPException(400, "You cannot delete your own account")
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(404, "User not found")
    db.delete(target)
    log_action(db, current, "user.delete", "user", user_id, {"email": target.email}, request=request)
    db.commit()
    return {"deleted": True}
