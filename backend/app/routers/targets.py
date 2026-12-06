import re
import time
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from ..database import get_db
from ..models import Target, TargetAuthConfig, Endpoint, Scan, Finding, User
from ..schemas import TargetCreate, TargetUpdate, TargetOut, TargetAuthConfigIn, TargetAuthConfigOut, EndpointOut
from ..rbac import require_permission
from ..audit import log_action

router = APIRouter(prefix="/targets", tags=["targets"])


def _clean_name(name: str) -> str:
    n = (name or "").strip()
    if not n:
        raise HTTPException(400, "Name is required.")
    if len(n) > 120:
        raise HTTPException(400, "Name is too long (max 120 characters).")
    return n


def _clean_base_url(url: str) -> str:
    u = (url or "").strip()
    if not re.match(r"^https?://[^\s/]+", u, re.IGNORECASE):
        raise HTTPException(400, "Base URL must start with http:// or https:// and include a host, e.g. http://dvwa:80")
    return u


@router.post("", response_model=TargetOut, summary="Create a target", description="Register a new API target (name + base URL) to scan against.")
def create_target(payload: TargetCreate, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("targets:write"))):
    target = Target(name=_clean_name(payload.name), base_url=_clean_base_url(payload.base_url), description=(payload.description or "").strip())
    db.add(target)
    db.flush()   # assign the id so the audit entry references it
    log_action(db, user, "target.create", "target", target.id, {"name": target.name, "base_url": target.base_url}, request=request)
    db.commit()
    db.refresh(target)
    return target


@router.get("", response_model=list[TargetOut], summary="List targets")
def list_targets(db: Session = Depends(get_db), user: User = Depends(require_permission("targets:read"))):
    targets = db.query(Target).order_by(Target.name).all()

    # Three grouped queries instead of N+1 per target.
    endpoint_counts = dict(db.query(Endpoint.target_id, func.count(Endpoint.id)).group_by(Endpoint.target_id).all())
    scan_stats = {
        tid: (n, last)
        for tid, n, last in db.query(Scan.target_id, func.count(Scan.id), func.max(Scan.created_at)).group_by(Scan.target_id).all()
    }
    finding_counts = dict(
        db.query(Scan.target_id, func.count(Finding.id))
        .join(Finding, Finding.scan_id == Scan.id)
        .group_by(Scan.target_id).all()
    )

    out = []
    for t in targets:
        item = TargetOut.model_validate(t)
        item.endpoint_count = endpoint_counts.get(t.id, 0)
        item.scan_count, item.last_scan_at = scan_stats.get(t.id, (0, None))
        item.finding_count = finding_counts.get(t.id, 0)
        out.append(item)
    return out


@router.get("/{target_id}", response_model=TargetOut, summary="Get a target")
def get_target(target_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("targets:read"))):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    return target


@router.put("/{target_id}", response_model=TargetOut, summary="Edit a target's name, base URL or description")
def update_target(target_id: str, payload: TargetUpdate, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("targets:write"))):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    changes = {}
    if payload.name is not None:
        new = _clean_name(payload.name)
        if new != target.name:
            changes["name"] = {"from": target.name, "to": new}
            target.name = new
    if payload.base_url is not None:
        new = _clean_base_url(payload.base_url)
        if new != target.base_url:
            changes["base_url"] = {"from": target.base_url, "to": new}
            target.base_url = new
    if payload.description is not None:
        new = payload.description.strip()
        if new != (target.description or ""):
            changes["description"] = True
            target.description = new
    if changes:
        log_action(db, user, "target.update", "target", target_id, changes, request=request)
        db.commit()
        db.refresh(target)
    return target


@router.post("/{target_id}/test-connection", summary="Check that the backend can reach the target's base URL")
async def test_connection(target_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("targets:write"))):
    """Sends one unauthenticated GET to the base URL *from the backend container*
    (which is where scans run). Any HTTP response - even 404 or 401 - means reachable."""
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    start = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=8, verify=False, follow_redirects=False) as client:
            r = await client.get(target.base_url)
        return {"ok": True, "status_code": r.status_code, "elapsed_ms": int((time.monotonic() - start) * 1000),
                "server": r.headers.get("server", ""), "detail": ""}
    except httpx.TimeoutException:
        detail = "Timed out after 8 seconds - the host did not answer."
    except httpx.ConnectError as e:
        msg = str(e)
        if any(k in msg for k in ("Name or service not known", "Temporary failure in name resolution", "nodename nor servname", "getaddrinfo")):
            detail = ("Hostname could not be resolved. If it is a Docker container name, connect that container to the "
                      "apisec network (docker network connect <apisec_net> <container>).")
        else:
            detail = f"Could not connect: {msg}. Note: localhost inside Docker means the backend container itself."
    except Exception as e:  # invalid URL, TLS errors, ...
        detail = f"Request failed: {e}"
    return {"ok": False, "status_code": None, "elapsed_ms": int((time.monotonic() - start) * 1000), "server": "", "detail": detail}


@router.delete("/{target_id}/endpoints", summary="Delete all imported endpoints of a target")
def clear_endpoints(target_id: str, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("targets:write"))):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    n = db.query(Endpoint).filter(Endpoint.target_id == target_id).delete(synchronize_session=False)
    log_action(db, user, "target.clear_endpoints", "target", target_id, {"name": target.name, "deleted": n}, request=request)
    db.commit()
    return {"deleted": n}


@router.delete("/{target_id}", summary="Delete a target", description="Also deletes its endpoints, scans, and findings (cascade).")
def delete_target(target_id: str, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("targets:write"))):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")
    target_name = target.name
    db.delete(target)
    try:
        log_action(db, user, "target.delete", "target", target_id, {"name": target_name}, request=request)
        db.commit()
    except IntegrityError:
        # Defense in depth: if some future related table lacks a cascade
        # relationship, fail with a clear message instead of a raw 500.
        db.rollback()
        raise HTTPException(
            500,
            f"Could not delete target '{target_name}': it still has related records "
            f"that aren't set up to cascade-delete. Check server logs for the exact table."
        )
    return {"deleted": True}


@router.put("/{target_id}/auth", response_model=TargetAuthConfigOut, summary="Set a target's authentication config")
def set_target_auth(target_id: str, payload: TargetAuthConfigIn, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("targets:write"))):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")

    auth_config = db.query(TargetAuthConfig).filter(TargetAuthConfig.target_id == target_id).first()
    if not auth_config:
        auth_config = TargetAuthConfig(target_id=target_id)
        db.add(auth_config)

    for field, value in payload.model_dump().items():
        setattr(auth_config, field, value)

    log_action(db, user, "target.set_auth", "target", target_id, {"auth_type": payload.auth_type}, request=request)
    db.commit()
    db.refresh(auth_config)

    # A cached Repeater session (see manual.py) is now for the OLD credentials - drop it so
    # the next "Send" logs in again instead of reusing a token for a config that no longer exists.
    from . import manual as _manual
    _manual._auth_cache.pop(target_id, None)

    return auth_config


@router.get("/{target_id}/endpoints", response_model=list[EndpointOut], summary="List a target's imported endpoints")
def list_endpoints(target_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("targets:read"))):
    return db.query(Endpoint).filter(Endpoint.target_id == target_id).all()
