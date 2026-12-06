from fastapi import FastAPI, Request
from fastapi.responses import Response
from fastapi.middleware.cors import CORSMiddleware

from .config import settings
from .database import Base, engine, SessionLocal
from .schema_sync import sync_missing_columns
from .models import User, UserRole
from .security import hash_password
from .routers import (
    auth, targets, imports, scans, findings, reports, manual,
    test_suites, dashboard, integrations, users, roles, audit_logs, templates,
)

TAGS_METADATA = [
    {"name": "auth", "description": "Log in and obtain the bearer JWT used by every other endpoint."},
    {"name": "user-management", "description": "Manage user accounts, built-in roles (admin/tester/viewer), and custom roles built from granular permissions."},
    {"name": "targets", "description": "**Discovery** - register API targets, configure their authentication, and browse their imported endpoint inventory."},
    {"name": "import", "description": "**Discovery** - populate a target's endpoint inventory from a Swagger/OpenAPI file, a Postman collection, a URL, or pasted spec text."},
    {"name": "scans", "description": "**Security Testing** - create and run scans (regular/custom/deep/all/bulk), backed by test suites and OWASP-category-grouped modules."},
    {"name": "test-suites", "description": "**Security Testing** - save and reuse named sets of scan modules."},
    {"name": "findings", "description": "**Test Results** - list and triage the vulnerabilities a scan produced."},
    {"name": "reports", "description": "**Test Results** - export a scan's findings as HTML/PDF/XML, or push them into DefectDojo."},
    {"name": "manual", "description": "**DAST** - the manual testing workspace (request repeater), reusing a target's configured authentication."},
    {"name": "dashboard", "description": "**Threat Protection** - aggregate stats, a Bangladesh Bank ICT Security Guideline compliance breakdown, and a findings-derived threats feed."},
    {"name": "audit", "description": "Read-only, append-only log of who did what across the platform."},
]

app = FastAPI(
    title="APISec DAST",
    version="0.2.0",
    description=(
        "Self-hosted, Docker-deployable API security testing platform (manual + automated), "
        "built around the OWASP API Security Top 10 (2023).\n\n"
        "Every endpoint below is real, callable API - this documentation is generated directly "
        "from the running code (FastAPI/OpenAPI), so it cannot drift out of sync with what the "
        "server actually does. See `docs/API_REFERENCE.md` in the project repo for a curated, "
        "example-driven walkthrough organized by workflow (Discovery, Security Testing, Test "
        "Results, Threat Protection, DAST, User Management)."
    ),
    openapi_tags=TAGS_METADATA,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


app.include_router(auth.router)
app.include_router(users.router)
app.include_router(roles.router)
app.include_router(targets.router)
app.include_router(imports.router)
app.include_router(scans.router)
app.include_router(test_suites.router)
app.include_router(findings.router)
app.include_router(reports.router)
app.include_router(manual.router)
app.include_router(dashboard.router)
app.include_router(integrations.router)
app.include_router(audit_logs.router)
app.include_router(templates.router)


@app.on_event("startup")
def on_startup():
    Base.metadata.create_all(bind=engine)
    sync_missing_columns(engine, Base)
    db = SessionLocal()
    try:
        existing = db.query(User).filter(User.email == settings.admin_email).first()
        if not existing:
            admin = User(
                email=settings.admin_email,
                hashed_password=hash_password(settings.admin_password),
                role=UserRole.admin,
            )
            db.add(admin)
            db.commit()
    finally:
        db.close()


@app.get("/health", tags=["auth"], summary="Health check")
def health():
    return {"status": "ok", "version": "vectis-2.0"}


@app.get("/debug/auth", tags=["auth"], summary="Auth diagnostics — DISABLE IN PROD after troubleshooting")
def debug_auth(email: str = "admin@apisec.io"):
    """
    Diagnostic endpoint: shows whether a user exists and their role.
    Does NOT expose the password hash.
    Remove or restrict this endpoint once login is confirmed working.
    """
    from .database import SessionLocal as _SL
    from .models import User as _U
    db = _SL()
    try:
        user = db.query(_U).filter(_U.email == email.strip().lower()).first()
        all_users = db.query(_U).all()
        return {
            "queried_email": email.strip().lower(),
            "user_found": user is not None,
            "user_role": user.role if user else None,
            "hash_prefix": user.hashed_password[:10] + "..." if user else None,
            "all_users": [{"email": u.email, "role": u.role} for u in all_users],
        }
    finally:
        db.close()


# ── Inline notification endpoint ────────────────────────────────────────────
# Notifications are derived from recent scan completions + system events.
# In a future version, a dedicated Notification table will support real-time
# alerts for report-access requests, approval workflows, and scan failures.
from fastapi import Depends as _Depends
from .security import get_current_user as _get_current_user
from .database import SessionLocal as _SL
from .models import Scan as _Scan, ScanStatus as _SS, AuditLog as _AL, ReportRequest as _RR
from .rbac import resolve_permissions as _resolve_permissions

# Audit actions that admins should be alerted about (never your own actions).
_ADMIN_ALERT_ACTIONS = {
    "report.download": ("report", "Report downloaded"),
    "permission.denied": ("info", "Permission denied"),
    "auth.login_failed": ("info", "Failed login attempt"),
}


def _iso_utc(dt):
    return (dt.isoformat() + "Z") if dt else ""


@app.get("/notifications", tags=["notifications"])
def list_notifications(user=_Depends(_get_current_user)):
    """Recent notifications for the current user.

    Everyone: latest scan completions/failures.
    Users with audit_log:read (admins): also report downloads, denied
    permissions and failed logins made by *other* users.
    """
    db = _SL()
    try:
        notes = []
        scans = db.query(_Scan).filter(
            _Scan.status.in_([_SS.completed, _SS.failed]), _Scan.archived.is_(False)
        ).order_by(_Scan.finished_at.desc()).limit(10).all()
        for s in scans:
            ts = _iso_utc(s.finished_at)
            if s.status == _SS.completed:
                notes.append({
                    "id": f"scan-{s.id}", "type": "scan", "ts": ts,
                    "title": f"Scan completed: {s.name}",
                    "message": f"{s.requests_sent} requests sent across {len(s.modules_enabled or [])} modules.",
                })
            else:
                notes.append({
                    "id": f"scan-{s.id}", "type": "info", "ts": ts,
                    "title": f"Scan failed: {s.name}",
                    "message": (s.error_message or "Unknown error")[:100],
                })

        perms = _resolve_permissions(user, db)

        # Requester: told when an admin closes their report ticket.
        closed = (
            db.query(_RR)
            .filter(_RR.requester_email == user.email, _RR.status == "closed")
            .order_by(_RR.closed_at.desc()).limit(5).all()
        )
        for r in closed:
            notes.append({
                "id": f"reqdone-{r.id}", "type": "success", "ts": _iso_utc(r.closed_at),
                "title": "Your report request was completed",
                "message": (r.admin_comment or "")[:200],
                "link": "/dashboard",
            })

        # Admins: open report tickets that need action.
        if "report_requests:manage" in perms:
            open_reqs = (
                db.query(_RR).filter(_RR.status == "open")
                .order_by(_RR.created_at.desc()).limit(15).all()
            )
            for r in open_reqs:
                notes.append({
                    "id": f"req-{r.id}", "type": "report", "ts": _iso_utc(r.created_at),
                    "title": "Report access requested",
                    "message": f"{r.requester_email} is waiting for a report. Open the ticket, send it, then close it with a comment.",
                    "link": "/report-requests",
                })

        if "audit_log:read" in perms:
            rows = (
                db.query(_AL)
                .filter(_AL.action.in_(list(_ADMIN_ALERT_ACTIONS)))
                .filter(_AL.user_email != user.email)
                .order_by(_AL.created_at.desc())
                .limit(15)
                .all()
            )
            for r in rows:
                ntype, label = _ADMIN_ALERT_ACTIONS[r.action]
                d = r.details or {}
                who = r.user_email or d.get("email") or "unknown user"
                if r.action == "report.access_request":
                    msg = f"{who} is requesting access to the executive report."
                elif r.action == "report.download":
                    msg = f"{who} downloaded the {str(d.get('format', '')).upper()} report for \"{d.get('scan', r.resource_id)}\"."
                elif r.action == "permission.denied":
                    msg = f"{who} was denied \"{d.get('permission', '')}\" on {d.get('path', '')}."
                else:
                    msg = f"Failed login for {who} from {r.ip_address or 'unknown IP'}."
                notes.append({
                    "id": f"audit-{r.id}", "type": ntype, "ts": _iso_utc(r.created_at),
                    "title": label, "message": msg,
                })

        notes.sort(key=lambda n: n["ts"], reverse=True)
        return notes[:20]
    finally:
        db.close()
