import os
from fastapi import APIRouter, Depends
from fastapi.responses import FileResponse, JSONResponse
from ..models import User
from ..security import get_current_user

router = APIRouter(prefix="/templates", tags=["templates"])

TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "templates_static")

FILES = {
    "prerequisites": ("API_Testing_Prerequisites.xlsx",
                      "API Security Testing - Prerequisites.xlsx",
                      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    "msb": ("API_Minimal_Security_Baseline.xlsx",
            "API Minimal Security Baseline.xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    "tech-stack": ("API_Tech_Stack_Review.xlsx",
                   "API Tech Stack Review.xlsx",
                   "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
}


@router.get("", summary="List available downloadable template files")
def list_templates(user: User = Depends(get_current_user)):
    return [
        {
            "key": key,
            "filename": display_name,
            "description": {
                "prerequisites": "Share with developers/clients before a test — lists exactly what credentials, specs, and info we need per auth type.",
                "msb": "Minimal Security Baseline checklist — share after an assessment so developers know what controls to implement.",
                "tech-stack": "Tech stack information request — fill in before assessment so we can tailor our tests to the actual stack.",
            }[key],
            "download_url": f"/templates/{key}",
        }
        for key, (_, display_name, _) in FILES.items()
    ]


@router.get("/{key}", summary="Download a template Excel file")
def download_template(key: str, user: User = Depends(get_current_user)):
    if key not in FILES:
        return JSONResponse(status_code=404, content={"detail": f"Unknown template '{key}'. Available: {list(FILES.keys())}"})

    filename, display_name, media_type = FILES[key]
    path = os.path.abspath(os.path.join(TEMPLATES_DIR, filename))

    if not os.path.exists(path):
        return JSONResponse(status_code=503, content={"detail": "Template file not found on server. Rebuild the backend image."})

    return FileResponse(
        path=path,
        media_type=media_type,
        filename=display_name,
        headers={"Content-Disposition": f'attachment; filename="{display_name}"'},
    )
