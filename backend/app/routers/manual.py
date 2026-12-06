import base64
import re
import time
from typing import Optional
from collections import OrderedDict

import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import ManualRequestLog, Target, User
from ..schemas import ManualRequestIn, ManualRequestOut, ManualFileField
from ..rbac import require_permission
from ..scanner.target_auth import resolve_auth, AuthFlowError

router = APIRouter(prefix="/manual", tags=["manual"])

ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
STORED_BODY_LIMIT = 200_000        # characters kept in the history table
RETURNED_BODY_LIMIT = 1_000_000    # characters returned to the Repeater UI
MAX_UPLOAD_FILE_BYTES = 20 * 1024 * 1024   # 20 MB per file sent through the Repeater's manual
                                            # file picker (base64-encoded over JSON, so keep this
                                            # modest; the automated scanner's own oversized-upload
                                            # probe builds its payload directly, not through here)

# A login_flow/oauth2 target auth re-runs the target's own login request every
# time it is resolved. Resolving it fresh on EVERY single Repeater "Send" is
# wasteful and can have real side effects on the target (re-login attempts,
# session churn, tripping a login rate limiter) - so the resolved result is
# cached briefly per target and reused, exactly like a browser reusing a
# session instead of logging in again on every request. Call /manual/send
# with refresh_auth=true (surfaced in the UI as a "Refresh auth" action) to
# force a fresh login before it would otherwise expire.
_AUTH_CACHE_TTL_SECONDS = 50
_auth_cache: "OrderedDict[str, tuple]" = OrderedDict()   # target_id -> (expires_at, ResolvedAuth)
_AUTH_CACHE_MAX_TARGETS = 200


async def _cached_resolve_auth(target, force_refresh: bool) -> tuple:
    """Returns (ResolvedAuth, from_cache)."""
    now = time.monotonic()
    cached = _auth_cache.get(target.id)
    if not force_refresh and cached and cached[0] > now:
        return cached[1], True
    resolved = await resolve_auth(target.auth_config)
    _auth_cache[target.id] = (now + _AUTH_CACHE_TTL_SECONDS, resolved)
    _auth_cache.move_to_end(target.id)
    while len(_auth_cache) > _AUTH_CACHE_MAX_TARGETS:
        _auth_cache.popitem(last=False)
    return resolved, False


def _raw_headers(headers: httpx.Headers) -> list:
    """Header names in their original case, duplicates preserved (e.g. several Set-Cookie)."""
    return [[k.decode("latin-1"), v.decode("latin-1")] for k, v in headers.raw]


def _connect_error_text(e: Exception) -> str:
    msg = str(e)
    if any(k in msg for k in ("Name or service not known", "Temporary failure in name resolution", "nodename nor servname", "getaddrinfo")):
        return ("Hostname could not be resolved. If the target is a Docker container, connect it to the apisec network "
                "(docker network connect <apisec_net> <container>).")
    return f"Could not connect: {msg}. Note: 'localhost' inside Docker means the backend container itself."


@router.post("/send", response_model=ManualRequestOut)
async def send_request(payload: ManualRequestIn, db: Session = Depends(get_db), user: User = Depends(require_permission("manual:run"))):
    method = (payload.method or "").strip().upper()
    if method not in ALLOWED_METHODS:
        raise HTTPException(400, f"Unsupported method '{payload.method}'. Use one of: {', '.join(sorted(ALLOWED_METHODS))}.")
    url = (payload.url or "").strip()
    if not re.match(r"^https?://[^\s/]+", url, re.IGNORECASE):
        raise HTTPException(400, "URL must start with http:// or https:// and include a host.")

    headers = dict(payload.headers or {})
    cookies = {}
    query_params = {}
    httpx_auth = None
    auth_from_cache = None

    if payload.use_target_auth and payload.target_id:
        target = db.query(Target).filter(Target.id == payload.target_id).first()
        if not target:
            raise HTTPException(404, "Target not found")
        try:
            resolved, auth_from_cache = await _cached_resolve_auth(target, force_refresh=bool(payload.refresh_auth))
        except AuthFlowError as e:
            raise HTTPException(502, f"Could not apply the target's authentication: {e}")
        headers.update(resolved.headers)
        cookies.update(resolved.cookies)
        query_params.update(resolved.query_params)
        httpx_auth = resolved.httpx_auth

    # Multipart/form-data mode: real files, picked by the user in the Repeater, go out as
    # actual file parts (not something that can be typed as raw request text). httpx builds
    # the multipart body and its own boundary/Content-Type header from files=/data=, so any
    # Content-Type the caller supplied is dropped for this mode rather than conflicting with it.
    is_formdata = payload.body_mode == "formdata"
    httpx_files = None
    httpx_data = None
    stored_body_summary = payload.body or ""
    if is_formdata:
        httpx_files = {}
        for f in payload.files or []:
            try:
                content = base64.b64decode(f.content_base64)
            except Exception:
                raise HTTPException(400, f"Could not decode the uploaded file for field '{f.field}' - it was not valid base64.")
            if len(content) > MAX_UPLOAD_FILE_BYTES:
                raise HTTPException(
                    400,
                    f"'{f.filename}' is {len(content) / (1024 * 1024):.1f} MB, over the Repeater's "
                    f"{MAX_UPLOAD_FILE_BYTES // (1024 * 1024)} MB manual-upload limit.",
                )
            httpx_files[f.field] = (f.filename or "file", content, f.content_type or "application/octet-stream")
        httpx_data = dict(payload.form_fields or {}) or None
        headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        summary_lines = [f"{k}: {v}" for k, v in (payload.form_fields or {}).items()]
        summary_lines += [f"{f.field}: <file> {f.filename} ({len(base64.b64decode(f.content_base64))} bytes, {f.content_type})" for f in (payload.files or [])]
        stored_body_summary = "[multipart/form-data]\n" + "\n".join(summary_lines)

    timeout = max(1, min(payload.timeout or 30, 120))
    start = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=timeout, verify=False, follow_redirects=bool(payload.follow_redirects), max_redirects=10) as client:
            resp = await client.request(
                method, url, headers=headers, cookies=cookies,
                params=query_params or None, auth=httpx_auth,
                content=(payload.body.encode("utf-8") if payload.body else None) if not is_formdata else None,
                data=httpx_data, files=httpx_files,
            )
    except httpx.TimeoutException:
        raise HTTPException(504, f"No response within {timeout} seconds.")
    except httpx.ConnectError as e:
        raise HTTPException(502, _connect_error_text(e))
    except httpx.TooManyRedirects:
        raise HTTPException(502, "Too many redirects (more than 10).")
    except Exception as e:
        raise HTTPException(502, f"Request failed: {e}")
    elapsed_ms = int((time.monotonic() - start) * 1000)

    body_text = resp.text
    log = ManualRequestLog(
        target_id=payload.target_id,
        method=method,
        url=url,
        request_headers=headers,
        request_body=stored_body_summary,
        response_status=resp.status_code,
        response_headers=dict(resp.headers),
        response_body=body_text[:STORED_BODY_LIMIT],
        response_time_ms=elapsed_ms,
        label=payload.label or "",
    )
    db.add(log)
    db.commit()
    db.refresh(log)

    out = ManualRequestOut.model_validate(log)
    out.response_body = body_text[:RETURNED_BODY_LIMIT]
    out.response_truncated = len(body_text) > RETURNED_BODY_LIMIT
    out.response_headers_list = _raw_headers(resp.headers)
    out.response_size = len(resp.content)
    out.reason = resp.reason_phrase
    out.http_version = resp.http_version
    out.sent_url = str(resp.request.url)
    out.sent_headers = _raw_headers(resp.request.headers)
    out.redirects = [str(r.url) for r in resp.history]
    out.auth_from_cache = auth_from_cache
    return out


@router.get("/history", response_model=list[ManualRequestOut])
def history(target_id: Optional[str] = None, db: Session = Depends(get_db), user: User = Depends(require_permission("manual:run"))):
    q = db.query(ManualRequestLog)
    if target_id:
        q = q.filter(ManualRequestLog.target_id == target_id)
    return q.order_by(ManualRequestLog.created_at.desc()).limit(200).all()


@router.delete("/history/{item_id}")
def delete_history_item(item_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("manual:run"))):
    n = db.query(ManualRequestLog).filter(ManualRequestLog.id == item_id).delete(synchronize_session=False)
    db.commit()
    return {"deleted": n}


@router.delete("/history")
def clear_history(target_id: Optional[str] = None, db: Session = Depends(get_db), user: User = Depends(require_permission("manual:run"))):
    q = db.query(ManualRequestLog)
    if target_id:
        q = q.filter(ManualRequestLog.target_id == target_id)
    n = q.delete(synchronize_session=False)
    db.commit()
    return {"deleted": n}
