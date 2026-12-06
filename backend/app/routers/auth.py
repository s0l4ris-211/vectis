import re
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User
from ..schemas import LoginRequest, TokenResponse
from ..security import verify_password, create_access_token, get_current_user
from ..rate_limit import get_client_ip, check_rate_limit, record_failure, clear_attempts
from ..audit import log_action
from ..rbac import resolve_permissions

router = APIRouter(prefix="/auth", tags=["auth"])

EMAIL_RE  = re.compile(r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$')
MAX_EMAIL = 254
MAX_PASS  = 128

# Generic message — never reveal whether it's the email or the password
# that is wrong; that prevents account enumeration attacks.
_INVALID = "Invalid email or password."


@router.post("/login", response_model=TokenResponse, summary="Exchange credentials for a JWT")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = get_client_ip(request)

    # ── Input sanitation ─────────────────────────────────────────────────
    # Email: strip whitespace and lowercase (emails are case-insensitive)
    # Password: NEVER strip — leading/trailing spaces may be intentional
    email    = (payload.email    or "").strip().lower()
    password = (payload.password or "")

    # Basic format validation — return specific 422 codes only for format issues,
    # never for authentication failures (that stays generic to prevent enumeration)
    if not email:
        raise HTTPException(422, "email_required")
    if len(email) > MAX_EMAIL or not EMAIL_RE.match(email):
        raise HTTPException(422, "email_format")
    if not password:
        raise HTTPException(422, "password_required")
    if len(password) > MAX_PASS:
        raise HTTPException(422, "password_too_long")

    # ── Rate-limit check (BEFORE the DB query) ────────────────────────────
    # This rejects IPs that have exceeded MAX_ATTEMPTS failed logins.
    check_rate_limit(ip)

    # ── Authenticate ──────────────────────────────────────────────────────
    # Authenticate — constant-time path so timing never leaks whether the
    # email exists. We always call verify_password regardless.
    user = db.query(User).filter(User.email == email).first()

    if user is None:
        # Constant-time: run a dummy verify so response time doesn't reveal
        # that the email was not found.
        try:
            verify_password("dummy", "$2b$12$Ak8cqoqVv1lq8TjBkMFJTuyPKe6hqK5ZMl5Fd7UmSA8j7Ge/o7dGS")
        except Exception:
            pass
        record_failure(ip)
        log_action(db, None, "auth.login_failed", "user", "", {"email": email, "reason": "unknown_email"},
                   request=request, status="failed")
        db.commit()
        raise HTTPException(status_code=401, detail=_INVALID,
                            headers={"WWW-Authenticate": "Bearer"})

    # User found — verify password
    try:
        password_ok = verify_password(password, user.hashed_password)
    except Exception:
        # Corrupt hash or library error — treat as auth failure
        password_ok = False

    if not password_ok:
        record_failure(ip)
        log_action(db, user, "auth.login_failed", "user", user.id, {"reason": "bad_password"},
                   request=request, status="failed")
        db.commit()
        raise HTTPException(status_code=401, detail=_INVALID,
                            headers={"WWW-Authenticate": "Bearer"})

    clear_attempts(ip)
    log_action(db, user, "auth.login", "user", user.id, {"role": str(getattr(user.role, "value", user.role))},
               request=request)
    db.commit()
    token = create_access_token(subject=user.email, role=user.role)
    return {"access_token": token, "token_type": "bearer"}


@router.get("/me", summary="Current user info")
def get_me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return {"id": user.id, "email": user.email, "role": user.role,
            "permissions": sorted(resolve_permissions(user, db))}
