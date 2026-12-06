from io import BytesIO
from datetime import datetime
from typing import List

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)

from ..models import Finding, Scan, Target
from ..compliance.bb_ict_mapping import get_compliance_mapping
from ..compliance.pci_dss_mapping import get_pci_dss_mapping
from .severity_policy import (
    CVSS_VERSION, SEVERITY_CVSS_RANGE, SEVERITY_FIX_TIME, SUMMARY_FOOTNOTE,
)

SEVERITY_HEX = {
    "Critical": "#7a1f1f",
    "High": "#c0392b",
    "Medium": "#d68910",
    "Low": "#27ae60",
    "Informational": "#2e86c1",
}
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def generate_pdf_report(scan: Scan, target: Target, findings: List[Finding], include_compliance: bool = True) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=24 * mm, bottomMargin=18 * mm)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleX", parent=styles["Title"], textColor=colors.HexColor("#12233d"))
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], textColor=colors.HexColor("#12233d"))
    h4 = ParagraphStyle("H4", parent=styles["Heading4"], textColor=colors.HexColor("#12233d"), spaceBefore=6)
    body = styles["BodyText"]
    mono = ParagraphStyle("Mono", parent=styles["Code"], fontSize=7, leading=9, backColor=colors.HexColor("#1e1e1e"), textColor=colors.whitesmoke)

    elements = []
    elements.append(Paragraph("API Security Assessment Report", title_style))
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(f"<b>Target Name:</b> {_safe(target.name)}", body))
    elements.append(Paragraph(f"<b>Target URL:</b> {_safe(target.base_url)}", body))
    elements.append(Paragraph(f"<b>Scan:</b> {scan.name or scan.id}", body))
    elements.append(Paragraph(f"<b>Modules run:</b> {', '.join(scan.modules_enabled)}", body))
    elements.append(Paragraph(f"<b>Generated:</b> {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}", body))
    elements.append(Spacer(1, 16))

    findings_sorted = sorted(findings, key=lambda f: SEVERITY_ORDER.index(_sev(f)))
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings_sorted:
        counts[_sev(f)] += 1

    elements.append(Paragraph("Executive Summary", h2))
    head_style = ParagraphStyle("SumHead", parent=body, textColor=colors.white, fontName="Helvetica-Bold", fontSize=9, leading=11)
    cell_style = ParagraphStyle("SumCell", parent=body, fontSize=9, leading=11)
    sev_style = ParagraphStyle("SumSev", parent=cell_style, textColor=colors.white, fontName="Helvetica-Bold")
    summary_data = [[
        Paragraph("Severity", head_style), Paragraph("Findings", head_style),
        Paragraph(f"CVSS v{CVSS_VERSION} Score Range", head_style), Paragraph("Recommended Fix Time", head_style),
    ]]
    for s_name in SEVERITY_ORDER:
        summary_data.append([
            Paragraph(s_name, sev_style), Paragraph(f"<b>{counts[s_name]}</b>", cell_style),
            Paragraph(SEVERITY_CVSS_RANGE[s_name], cell_style), Paragraph(SEVERITY_FIX_TIME[s_name], cell_style),
        ])
    summary_data.append([
        Paragraph("<b>Total</b>", cell_style), Paragraph(f"<b>{sum(counts.values())}</b>", cell_style),
        Paragraph("", cell_style), Paragraph("", cell_style),
    ])
    summary_table = Table(summary_data, colWidths=[32 * mm, 20 * mm, 42 * mm, 65 * mm])
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#12233d")),
        ("GRID", (0, 0), (-1, -1), 0.8, colors.HexColor("#5b6b7f")),
        ("BOX", (0, 0), (-1, -1), 1.5, colors.HexColor("#12233d")),
        ("BACKGROUND", (0, -1), (-1, -1), colors.HexColor("#e8edf3")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for i, s_name in enumerate(SEVERITY_ORDER, start=1):
        style_cmds.append(("BACKGROUND", (0, i), (0, i), colors.HexColor(SEVERITY_HEX[s_name])))
    summary_table.setStyle(TableStyle(style_cmds))
    elements.append(summary_table)
    note_style = ParagraphStyle("Note", parent=body, fontSize=8, leading=10, textColor=colors.HexColor("#55606e"), spaceBefore=6)
    elements.append(Paragraph(SUMMARY_FOOTNOTE, note_style))
    elements.append(PageBreak())

    elements.append(Paragraph("Findings", h2))
    if not findings_sorted:
        elements.append(Paragraph("No findings were identified for the modules and endpoints in scope.", body))

    for f in findings_sorted:
        sev = _sev(f)
        elements.append(Spacer(1, 10))
        elements.append(Paragraph(f'<font color="{SEVERITY_HEX[sev]}"><b>[{sev}]</b></font> {_safe(f.title)}', h2))
        elements.append(Paragraph(f"<b>Endpoint:</b> {_safe(f.endpoint_method)} {_safe(f.endpoint_path)} &nbsp;&nbsp; <b>CVSS:</b> {_safe(str(f.cvss_score or 'N/A'))}", body))
        elements.append(Paragraph(f"<b>OWASP Category:</b> {_safe(f.owasp_category)}", body))
        elements.append(Paragraph("Description", h4))
        elements.append(Paragraph(_safe(f.description), body))
        elements.append(Paragraph("Impact", h4))
        elements.append(Paragraph(_safe(f.impact), body))
        elements.append(Paragraph("Remediation", h4))
        elements.append(Paragraph(_safe(f.remediation), body))
        if f.references:
            elements.append(Paragraph("References", h4))
            for r in f.references:
                elements.append(Paragraph(_safe(r), body))
        if include_compliance:
            bb_mapping = get_compliance_mapping(f.owasp_category)
            pci_mapping = get_pci_dss_mapping(f.owasp_category)
            elements.append(Paragraph("Bangladesh Bank ICT Security Guideline v4.0 (2023) Cross-Reference", h4))
            elements.append(Paragraph(
                f"<b>Control area:</b> {bb_mapping['control_area']}<br/>"
                f"<b>Reference:</b> {bb_mapping['guideline_reference']} "
                f"(<link href=\"{bb_mapping['reference_url']}\">source</link>)<br/>"
                f"<b>Note:</b> {bb_mapping['note']}", body
            ))
            elements.append(Paragraph("PCI DSS v4.0 Cross-Reference", h4))
            elements.append(Paragraph(
                f"<b>Requirement:</b> {pci_mapping['requirement']} "
                f"(<link href=\"{pci_mapping['reference_url']}\">source</link>)<br/>"
                f"<b>Note:</b> {pci_mapping['note']}", body
            ))
        elements.append(Paragraph("Evidence (request)", h4))
        elements.append(Paragraph(_safe(f.evidence_request)[:1500], mono))
        elements.append(Paragraph("Evidence (response)", h4))
        elements.append(Paragraph(_safe(f.evidence_response)[:1500], mono))

    doc.build(elements)
    return buf.getvalue()


def _sev(f: Finding) -> str:
    return f.severity.value if hasattr(f.severity, "value") else f.severity


def _safe(text: str) -> str:
    if not text:
        return ""
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br/>"))
