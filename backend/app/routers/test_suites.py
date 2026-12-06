from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import TestSuite, User
from ..schemas import TestSuiteCreate, TestSuiteOut
from ..rbac import require_permission
from ..audit import log_action
from ..scanner.modules import MODULE_REGISTRY

router = APIRouter(prefix="/test-suites", tags=["test-suites"])


@router.post("", response_model=TestSuiteOut, summary="Save a test suite")
def create_suite(payload: TestSuiteCreate, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("test_suites:write"))):
    modules = [m for m in payload.modules if m in MODULE_REGISTRY]
    if not modules:
        raise HTTPException(400, "At least one valid module is required")
    suite = TestSuite(name=payload.name, description=payload.description or "", modules=modules)
    db.add(suite)
    log_action(db, user, "test_suite.create", "test_suite", suite.id, {"name": payload.name, "modules": modules}, request=request)
    db.commit()
    db.refresh(suite)
    return suite


@router.get("", response_model=list[TestSuiteOut], summary="List test suites")
def list_suites(db: Session = Depends(get_db), user: User = Depends(require_permission("test_suites:read"))):
    return db.query(TestSuite).order_by(TestSuite.created_at.desc()).all()


@router.delete("/{suite_id}", summary="Delete a test suite")
def delete_suite(suite_id: str, request: Request, db: Session = Depends(get_db), user: User = Depends(require_permission("test_suites:write"))):
    suite = db.query(TestSuite).filter(TestSuite.id == suite_id).first()
    if not suite:
        raise HTTPException(404, "Test suite not found")
    db.delete(suite)
    log_action(db, user, "test_suite.delete", "test_suite", suite_id, {"name": suite.name}, request=request)
    db.commit()
    return {"deleted": True}
