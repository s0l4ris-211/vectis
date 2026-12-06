"""Auto-sync module: called after every completed scan to push findings
to DefectDojo when defectdojo_auto_sync is enabled in IntegrationSettings."""
from sqlalchemy.orm import Session
from .models import IntegrationSettings


async def auto_sync_defectdojo(scan_id: str, db: Session) -> None:
    settings = db.query(IntegrationSettings).filter(
        IntegrationSettings.id == "default"
    ).first()

    if not settings:
        return
    if not getattr(settings, "defectdojo_auto_sync", False):
        return
    if not settings.defectdojo_url or not settings.defectdojo_api_key:
        return

    from .routers.integrations import push_scan_to_defectdojo
    await push_scan_to_defectdojo(scan_id, db)
