from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Request
from sqlalchemy.orm import Session

from ..database import get_db, SessionLocal
from ..models import Scan, Target, TestSuite, User, ScanStatus
from ..schemas import ScanCreate, ScanOut, BulkScanCreate
from ..rbac import require_permission
from ..audit import log_action
from ..scanner.engine import run_scan
from ..scanner.modules import SCAN_MODE_PRESETS, MODULE_REGISTRY, MODULE_CATEGORIES

router = APIRouter(prefix="/scans", tags=["scans"])


def _resolve_modules(mode: str, payload_modules: list, test_suite_id, db: Session) -> list:
    if test_suite_id:
        suite = db.query(TestSuite).filter(TestSuite.id == test_suite_id).first()
        if not suite:
            raise HTTPException(404, "Test suite not found")
        return suite.modules

    if mode not in SCAN_MODE_PRESETS:
        raise HTTPException(400, f"Unknown scan mode '{mode}'. Choose from: {list(SCAN_MODE_PRESETS.keys())}")

    if mode == "custom":
        modules = [m for m in payload_modules if m in MODULE_REGISTRY]
        if not modules:
            raise HTTPException(400, "Custom mode requires at least one valid module in modules_enabled")
        return modules

    return SCAN_MODE_PRESETS[mode]


@router.post("", response_model=ScanOut)
def create_scan(
    payload: ScanCreate,
    background_tasks: BackgroundTasks,
    request: Request,
    mode: str = "regular",  # regular | custom | deep | all - ignored if test_suite_id is set
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("scans:run")),
):
    target = db.query(Target).filter(Target.id == payload.target_id).first()
    if not target:
        raise HTTPException(404, "Target not found")

    # Prevent accidental duplicate concurrent scans on the same target
    already_running = db.query(Scan).filter(
        Scan.target_id == target.id,
        Scan.status.in_([ScanStatus.running, ScanStatus.queued]),
    ).first()
    if already_running:
        raise HTTPException(
            409,
            f"A scan is already running on '{target.name}'. "
            f"Wait for it to finish or Cancel it before starting a new one."
        )

    modules = _resolve_modules(mode, payload.modules_enabled, payload.test_suite_id, db)

    scan = Scan(
        target_id=target.id,
        test_suite_id=payload.test_suite_id,
        name=payload.name or f"{mode} scan of {target.name}",
        modules_enabled=modules,
        scan_mode=mode,
        status=ScanStatus.queued,
    )
    db.add(scan)
    log_action(db, user, "scan.run", "scan", scan.id, {"target": target.name, "mode": mode, "modules": modules}, request=request)
    db.commit()
    db.refresh(scan)

    background_tasks.add_task(run_scan, scan.id, SessionLocal)
    return scan


@router.post("/bulk", response_model=list[ScanOut])
def create_bulk_scan(
    payload: BulkScanCreate,
    background_tasks: BackgroundTasks,
    request: Request,
    mode: str = "regular",
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("scans:run")),
):
    """Run the same scan configuration across multiple targets at once -
    equivalent to Akto's 'bulk testing' (run one test config against every
    API/collection you pick, rather than one at a time)."""
    if not payload.target_ids:
        raise HTTPException(400, "target_ids must contain at least one target")

    modules = _resolve_modules(mode, payload.modules_enabled, payload.test_suite_id, db)
    created_scans = []

    for target_id in payload.target_ids:
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            continue  # skip unknown targets rather than failing the whole batch
        scan = Scan(
            target_id=target.id,
            test_suite_id=payload.test_suite_id,
            name=payload.name or f"{mode} bulk scan of {target.name}",
            modules_enabled=modules,
            scan_mode=mode,
            status=ScanStatus.queued,
        )
        db.add(scan)
        created_scans.append(scan)

    db.commit()
    for scan in created_scans:
        db.refresh(scan)
        background_tasks.add_task(run_scan, scan.id, SessionLocal)

    log_action(db, user, "scan.run_bulk", "scan", "", {"mode": mode, "target_count": len(created_scans), "modules": modules}, request=request)
    db.commit()

    if not created_scans:
        raise HTTPException(404, "None of the provided target_ids were found")

    return created_scans


@router.get("", response_model=list[ScanOut])
def list_scans(target_id: str | None = None, db: Session = Depends(get_db), user: User = Depends(require_permission("scans:read"))):
    q = db.query(Scan).filter(Scan.archived.is_(False))   # archived = cleared from history, findings kept
    if target_id:
        q = q.filter(Scan.target_id == target_id)
    return q.order_by(Scan.created_at.desc()).all()


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("scans:read"))):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan


@router.post("/{scan_id}/cancel", summary="Cancel a queued or running scan")
def cancel_scan(scan_id: str, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("scans:run"))):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status not in (ScanStatus.queued, ScanStatus.running):
        raise HTTPException(400, f"Scan is already {scan.status} — cannot cancel")
    scan.status = ScanStatus.cancelled
    scan.error_message = "Cancelled by user"
    scan.finished_at = datetime.utcnow()
    log_action(db, user, "scan.cancel", "scan", scan_id, {"name": scan.name}, request=request)
    db.commit()
    return {"cancelled": True}


@router.delete("/{scan_id}", summary="Remove a scan from history (optionally keeping its findings)")
def delete_scan(
    scan_id: str, request: Request,
    keep_findings: bool = False,
    db: Session = Depends(get_db), user: User = Depends(require_permission("scans:run")),
):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status == "running":
        raise HTTPException(400, "Cannot delete a running scan")
    if keep_findings:
        # Findings are owned by the scan (cascade delete), so hide it from
        # history instead of deleting the row.
        scan.archived = True
    else:
        db.delete(scan)
    log_action(db, user, "scan.delete", "scan", scan_id, {"name": scan.name, "keep_findings": keep_findings}, request=request)
    db.commit()
    return {"deleted": True, "findings_kept": keep_findings}


@router.get("/modes/available")
def list_scan_modes(user: User = Depends(require_permission("scans:read"))):
    return {
        "regular": {"description": "Fast baseline sweep - 4 core OWASP checks, low noise, good for frequent/CI runs.", "modules": SCAN_MODE_PRESETS["regular"]},
        "deep": {"description": "All modules + confirmation retries on noisy checks (BOLA, injection, SSRF, etc.) — best false-positive reduction, takes longer.", "modules": SCAN_MODE_PRESETS["deep"]},
        "all": {"description": "Every module, NO confirmation retries — maximum coverage and speed, higher noise. Use when you want every signal including unconfirmed candidates.", "modules": SCAN_MODE_PRESETS["all"]},
        "custom": {"description": "Caller-specified module list.", "modules": list(MODULE_REGISTRY.keys())},
    }


@router.get("/modules/categories")
def list_module_categories(user: User = Depends(require_permission("scans:read"))):
    """Modules grouped by OWASP-style category, for a categorized test picker
    (mirrors 'run tests by category' from other DAST tools)."""
    return MODULE_CATEGORIES
