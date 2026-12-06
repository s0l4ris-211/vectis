from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, Request
from sqlalchemy.orm import Session
import httpx

from ..database import get_db
from ..models import Target, Endpoint, User
from ..schemas import ImportSpecRequest, ImportSpecUrlRequest, EndpointOut
from ..rbac import require_permission
from ..audit import log_action
from ..scanner.importer import parse_spec

router = APIRouter(prefix="/import", tags=["import"])


@router.post("/spec-text", response_model=list[EndpointOut])
def import_spec_from_text(payload: ImportSpecRequest, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("import:write"))):
    """Import by pasting raw OpenAPI/Postman JSON or YAML text."""
    return _import_common(payload.target_id, payload.spec_type, payload.spec_content, db, user, request)


@router.post("/spec-url", response_model=list[EndpointOut])
async def import_spec_from_url(payload: ImportSpecUrlRequest, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("import:write"))):
    """Fetch a Swagger/OpenAPI JSON/YAML doc (or Postman collection) directly
    from a URL - e.g. http://api.internal.bank/swagger/v1/swagger.json - and
    import it. Requires the backend container to be able to reach that URL
    on the network."""
    try:
        async with httpx.AsyncClient(timeout=20, verify=False, follow_redirects=True) as client:
            resp = await client.get(payload.url)
            resp.raise_for_status()
            raw_text = resp.text
    except Exception as e:
        raise HTTPException(400, f"Failed to fetch spec from URL: {e}")
    return _import_common(payload.target_id, payload.spec_type, raw_text, db, user, request)


@router.post("/spec-file", response_model=list[EndpointOut])
async def import_spec_from_file(
    request: Request,
    target_id: str = Form(...),
    spec_type: str = Form(...),  # "openapi" | "postman"
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("import:write")),
):
    """Upload a Swagger/OpenAPI JSON/YAML file or a Postman collection (.json) file."""
    raw_bytes = await file.read()
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(400, "File must be UTF-8 text (JSON or YAML)")
    return _import_common(target_id, spec_type, raw_text, db, user, request)


def _import_common(target_id: str, spec_type: str, raw_text: str, db: Session, user: User, request: Request = None):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")

    other_type = "postman" if spec_type == "openapi" else "openapi"
    used_type = spec_type
    try:
        parsed_endpoints = parse_spec(spec_type, raw_text)
    except Exception:
        parsed_endpoints = []

    # A common mix-up: the dropdown says "Swagger/OpenAPI" but the file/text
    # is actually a Postman collection (or vice versa). Rather than fail on
    # a one-click selection error, fall back to the other format before
    # giving up - and tell the caller which one actually worked.
    if not parsed_endpoints:
        try:
            fallback_endpoints = parse_spec(other_type, raw_text)
        except Exception:
            fallback_endpoints = []
        if fallback_endpoints:
            parsed_endpoints = fallback_endpoints
            used_type = other_type

    if not parsed_endpoints:
        raise HTTPException(
            400,
            f"No endpoints found - tried parsing as both '{spec_type}' and '{other_type}'. "
            f"Check that the file is a valid OpenAPI/Swagger document or Postman collection.",
        )

    # Replace any previously imported (non-manual) endpoints for this target
    db.query(Endpoint).filter(Endpoint.target_id == target_id, Endpoint.source != "manual").delete()

    created = []
    for ep in parsed_endpoints:
        endpoint = Endpoint(target_id=target_id, **ep)
        db.add(endpoint)
        created.append(endpoint)

    db.commit()
    for e in created:
        db.refresh(e)
    log_action(db, user, "import.spec", "target", target_id, {
        "requested_spec_type": spec_type, "used_spec_type": used_type, "endpoints_imported": len(created),
    }, request=request)
    db.commit()
    return created
