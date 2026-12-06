from typing import Optional
from collections import Counter
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func

from ..database import get_db
from ..models import Target, Scan, Finding, User, ScanStatus, Severity
from ..rbac import require_permission
from ..scanner.modules import MODULE_REGISTRY
from ..compliance.bb_ict_mapping import get_compliance_mapping, BB_ICT_REFERENCE_URL
from ..compliance.pci_dss_mapping import get_pci_dss_mapping, PCI_DSS_REFERENCE_URL
from ..compliance.frameworks import FRAMEWORKS, get_framework_mapping

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview")
def overview(db: Session = Depends(get_db), user: User = Depends(require_permission("dashboard:read"))):
    total_targets = db.query(func.count(Target.id)).scalar()
    # Exclude archived (cleared-from-history) scans so this matches what the
    # Scans page actually shows - otherwise the counts drift apart as soon
    # as someone clears scan history, which is confusing.
    total_scans = db.query(func.count(Scan.id)).filter(Scan.archived.is_(False)).scalar()

    scans_by_status = dict(
        db.query(Scan.status, func.count(Scan.id))
        .filter(Scan.archived.is_(False))
        .group_by(Scan.status).all()
    )
    scans_by_status = {k.value if hasattr(k, "value") else k: v for k, v in scans_by_status.items()}

    findings_by_severity = dict(
        db.query(Finding.severity, func.count(Finding.id)).group_by(Finding.severity).all()
    )
    findings_by_severity = {k.value if hasattr(k, "value") else k: v for k, v in findings_by_severity.items()}
    for sev in Severity:
        findings_by_severity.setdefault(sev.value, 0)

    findings_by_status = dict(
        db.query(Finding.status, func.count(Finding.id)).group_by(Finding.status).all()
    )

    total_findings = sum(findings_by_severity.values())
    open_findings = findings_by_status.get("open", 0)
    remediated_findings = findings_by_status.get("fixed", 0)

    findings_by_category_raw = (
        db.query(Finding.owasp_category, func.count(Finding.id))
        .group_by(Finding.owasp_category)
        .order_by(func.count(Finding.id).desc())
        .all()
    )
    findings_by_category = [{"category": c, "count": n} for c, n in findings_by_category_raw]

    # ── Fields the Dashboard UI reads ─────────────────────────────────
    # Open Critical/High: only findings still "open" (not fixed / accepted / FP)
    open_critical_high = (
        db.query(func.count(Finding.id))
        .filter(Finding.status == "open")
        .filter(Finding.severity.in_([Severity.critical, Severity.high]))
        .scalar()
    ) or 0

    # Findings per scan (one grouped query, no N+1)
    counts_by_scan = dict(
        db.query(Finding.scan_id, func.count(Finding.id)).group_by(Finding.scan_id).all()
    )
    recent_rows = (
        db.query(Scan, Target)
        .join(Target, Scan.target_id == Target.id)
        .order_by(Scan.created_at.desc())
        .limit(10)
        .all()
    )
    recent_scans = [
        {
            "id": s.id,
            "name": s.name or f"{t.name} ({s.scan_mode})",
            "target_name": t.name,
            "status": s.status.value if hasattr(s.status, "value") else s.status,
            "findings_count": counts_by_scan.get(s.id, 0),
            "requests_sent": s.requests_sent or 0,
            "created_at": s.created_at.isoformat() if s.created_at else "",
        }
        for s, t in recent_rows
    ]

    top_rows = (
        db.query(Target.id, Target.name, Target.base_url, func.count(Finding.id))
        .join(Scan, Scan.target_id == Target.id)
        .join(Finding, Finding.scan_id == Scan.id)
        .group_by(Target.id, Target.name, Target.base_url)
        .order_by(func.count(Finding.id).desc())
        .limit(6)
        .all()
    )
    top_targets = [
        {"target_id": tid, "target_name": name, "base_url": url, "finding_count": n}
        for tid, name, url, n in top_rows
    ]

    return {
        "total_targets": total_targets,
        "total_scans": total_scans,
        "scans_by_status": scans_by_status,
        "total_findings": total_findings,
        "findings_by_severity": findings_by_severity,
        "by_severity": findings_by_severity,  # alias used by the Dashboard UI
        "findings_by_status": findings_by_status,
        "open_findings": open_findings,
        "open_critical_high": open_critical_high,
        "remediated_findings": remediated_findings,
        "findings_by_category": findings_by_category,
        "recent_scans": recent_scans,
        "top_targets": top_targets,
    }


@router.get("/compliance/frameworks")
def list_compliance_frameworks(user: User = Depends(require_permission("dashboard:read"))):
    """Available compliance frameworks for the ?framework= selector below."""
    frameworks = {
        "bb_ict": {"label": "Bangladesh Bank ICT Security Guideline v4.0", "reference_url": BB_ICT_REFERENCE_URL},
        "pci_dss": {"label": "PCI DSS v4.0", "reference_url": PCI_DSS_REFERENCE_URL},
    }
    for key, fw in FRAMEWORKS.items():
        frameworks[key] = {"label": fw["label"], "reference_url": fw["reference_url"]}
    return frameworks


@router.get("/compliance")
def compliance_breakdown(
    framework: str = "bb_ict",
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("dashboard:read")),
):
    """Groups all findings by control area/requirement under the selected
    compliance framework (bb_ict, pci_dss or any framework in compliance/frameworks.py)."""
    if framework not in ("bb_ict", "pci_dss") and framework not in FRAMEWORKS:
        framework = "bb_ict"

    rows = db.query(Finding.owasp_category, Finding.severity, Finding.status).all()

    by_area: dict = {}
    for owasp_category, severity, status in rows:
        if framework in FRAMEWORKS:
            mapping = get_framework_mapping(framework, owasp_category)
            area = mapping["requirement"]
            reference_label = mapping["reference_label"]
        elif framework == "pci_dss":
            mapping = get_pci_dss_mapping(owasp_category)
            area = mapping["requirement"]
            reference_label = mapping["requirement"]
        else:
            mapping = get_compliance_mapping(owasp_category)
            area = mapping["control_area"]
            reference_label = mapping["guideline_reference"]

        bucket = by_area.setdefault(area, {
            "control_area": area,
            "guideline_reference": reference_label,
            "reference_url": mapping["reference_url"],
            "note": mapping.get("note", ""),
            "total": 0, "open": 0, "by_severity": {}, "categories": [],
        })
        if owasp_category not in bucket["categories"]:
            bucket["categories"].append(owasp_category)
        bucket["total"] += 1
        sev = severity.value if hasattr(severity, "value") else severity
        bucket["by_severity"][sev] = bucket["by_severity"].get(sev, 0) + 1
        if status == "open":
            bucket["open"] += 1

    return {"framework": framework, "control_areas": sorted(by_area.values(), key=lambda b: -b["total"])}


@router.get("/threats")
def threats(
    target_id: Optional[str] = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("dashboard:read")),
):
    """A 'threats' feed built from open Critical/High findings across every
    target - NOT live API traffic monitoring. This tool has no traffic
    ingestion component (see ROADMAP.md), so this is a scan-results-based
    proxy for a threat view, not a runtime detection system. Labeled as
    such in the UI rather than implying real-time detection it doesn't do.
    """
    rows = (
        db.query(Finding, Scan, Target)
        .join(Scan, Finding.scan_id == Scan.id)
        .join(Target, Scan.target_id == Target.id)
        .filter(Finding.status == "open")
        .filter(Finding.severity.in_([Severity.critical, Severity.high]))
    )
    if target_id:
        rows = rows.filter(Scan.target_id == target_id)
    rows = rows.order_by(Finding.created_at.desc()).limit(200).all()
    return [
        {
            "finding_id": f.id,
            "title": f.title,
            "severity": f.severity.value if hasattr(f.severity, "value") else f.severity,
            "owasp_category": f.owasp_category,
            "target_name": t.name,
            "endpoint": f"{f.endpoint_method} {f.endpoint_path}",
            "scan_id": s.id,
            "discovered_at": (f.created_at.isoformat() + "Z") if f.created_at else "",
        }
        for f, s, t in rows
    ]


_SEV_RANK = ["Critical", "High", "Medium", "Low", "Informational"]


@router.get("/vulnerabilities")
def top_vulnerabilities(
    target_id: Optional[str] = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("dashboard:read")),
):
    """Vulnerability types ranked by how many distinct endpoints they affect.

    An endpoint is identified by (target, method, path), never by path alone,
    so two targets exposing the same path (e.g. GET /users) are never merged.
    Pass target_id to scope everything to a single target.
    """
    q = (
        db.query(Finding.module, Finding.severity, Finding.endpoint_method, Finding.endpoint_path, Scan.target_id)
        .join(Scan, Finding.scan_id == Scan.id)
    )
    if target_id:
        q = q.filter(Scan.target_id == target_id)

    groups = {}
    for module, sev, method, path, tid in q.all():
        g = groups.setdefault(module, {"findings": 0, "endpoints": set(), "targets": set(), "sev": Counter()})
        g["findings"] += 1
        g["targets"].add(tid)
        if method or path:
            g["endpoints"].add((tid, (method or "").upper(), path or ""))
        g["sev"][sev.value if hasattr(sev, "value") else str(sev)] += 1

    items = []
    for module, g in groups.items():
        mod = MODULE_REGISTRY.get(module)
        highest = next((x for x in _SEV_RANK if g["sev"].get(x)), "Informational")
        items.append({
            "module": module,
            "name": mod.name if mod else module.replace("_", " ").title(),
            "findings": g["findings"],
            "endpoints": len(g["endpoints"]),
            "targets": len(g["targets"]),
            "highest_severity": highest,
            "by_severity": {k: g["sev"].get(k, 0) for k in _SEV_RANK},
        })
    items.sort(key=lambda x: (x["endpoints"], x["findings"]), reverse=True)
    return {
        "target_id": target_id or "",
        "total_findings": sum(i["findings"] for i in items),
        "items": items[:12],
    }


@router.get("/threats/summary")
def threats_summary(
    target_id: Optional[str] = None,
    days: int = 14,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("dashboard:read")),
):
    """Aggregates behind the Threats page, computed over *all* open Critical/High
    findings (the /threats feed is capped at 200 rows, so it can't be used for totals).

    Everything is keyed per target - an endpoint is (target, method, path) - so
    adding more targets later never merges their data.
    """
    from datetime import datetime, timedelta

    days = max(7, min(days, 90))
    q = (
        db.query(
            Finding.module, Finding.severity, Finding.endpoint_method, Finding.endpoint_path,
            Finding.created_at, Scan.target_id, Target.name,
        )
        .join(Scan, Finding.scan_id == Scan.id)
        .join(Target, Scan.target_id == Target.id)
        .filter(Finding.status == "open")
        .filter(Finding.severity.in_([Severity.critical, Severity.high]))
    )
    if target_id:
        q = q.filter(Scan.target_id == target_id)

    now = datetime.utcnow()
    first_day = (now - timedelta(days=days - 1)).date()
    trend = {first_day + timedelta(days=i): {"critical": 0, "high": 0} for i in range(days)}

    cats, targets, spots = {}, {}, {}
    totals = {"critical": 0, "high": 0}
    ages = []

    for module, sev, method, path, created, tid, tname in q.all():
        key = "critical" if (sev.value if hasattr(sev, "value") else str(sev)) == "Critical" else "high"
        totals[key] += 1

        c = cats.setdefault(module, {"critical": 0, "high": 0})
        c[key] += 1

        t = targets.setdefault(tid, {"name": tname, "critical": 0, "high": 0})
        t[key] += 1

        if method or path:
            sp = spots.setdefault((tid, (method or "").upper(), path or ""), {"target_name": tname, "critical": 0, "high": 0})
            sp[key] += 1

        if created:
            ages.append((now - created).total_seconds() / 86400)
            d = created.date()
            if d in trend:
                trend[d][key] += 1

    def _name(module):
        mod = MODULE_REGISTRY.get(module)
        return mod.name if mod else (module or "other").replace("_", " ").title()

    by_category = sorted(
        ({"module": m, "name": _name(m), **v, "total": v["critical"] + v["high"]} for m, v in cats.items()),
        key=lambda x: (x["total"], x["critical"]), reverse=True,
    )[:8]
    by_target = sorted(
        ({"target_id": tid, **v, "total": v["critical"] + v["high"]} for tid, v in targets.items()),
        key=lambda x: (x["total"], x["critical"]), reverse=True,
    )[:8]
    hotspots = sorted(
        ({"target_id": k[0], "method": k[1], "path": k[2], **v, "total": v["critical"] + v["high"]} for k, v in spots.items()),
        key=lambda x: (x["critical"], x["total"]), reverse=True,
    )[:8]

    return {
        "totals": {
            "open_high_risk": totals["critical"] + totals["high"],
            "critical": totals["critical"],
            "high": totals["high"],
            "targets_affected": len(targets),
            "endpoints_affected": len(spots),
            "oldest_days": round(max(ages), 1) if ages else 0,
            "avg_age_days": round(sum(ages) / len(ages), 1) if ages else 0,
        },
        "by_category": by_category,
        "by_target": by_target,
        "hotspots": hotspots,
        "trend": [{"date": d.isoformat(), **v} for d, v in sorted(trend.items())],
    }
