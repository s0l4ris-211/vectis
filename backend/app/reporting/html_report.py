from datetime import datetime
from html import escape as _h
from typing import List
from ..models import Finding, Scan, Target
from ..compliance.bb_ict_mapping import get_compliance_mapping
from ..compliance.pci_dss_mapping import get_pci_dss_mapping
from .severity_policy import (
    CVSS_VERSION, SEVERITY_CVSS_RANGE, SEVERITY_FIX_TIME, SUMMARY_FOOTNOTE,
)

SEVERITY_COLORS = {
    "Critical": "#7a1f1f",
    "High": "#c0392b",
    "Medium": "#d68910",
    "Low": "#27ae60",
    "Informational": "#2e86c1",
}

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def generate_html_report(scan: Scan, target: Target, findings: List[Finding], include_compliance: bool = True) -> str:
    findings_sorted = sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.severity.value if hasattr(f.severity, "value") else f.severity))
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings_sorted:
        sev = f.severity.value if hasattr(f.severity, "value") else f.severity
        counts[sev] = counts.get(sev, 0) + 1

    summary_rows = "".join(
        f'<tr><td class="sev-cell" style="background:{SEVERITY_COLORS[s]}">{s}</td>'
        f'<td class="num">{counts[s]}</td>'
        f'<td>{SEVERITY_CVSS_RANGE[s]}</td>'
        f'<td>{SEVERITY_FIX_TIME[s]}</td></tr>'
        for s in SEVERITY_ORDER
    ) + f'<tr class="total"><td>Total</td><td class="num">{sum(counts.values())}</td><td></td><td></td></tr>'

    # Table of contents: the severity is a coloured (non-clickable) badge,
    # only the finding title is a link.
    toc_items = "".join(
        '<li><span class="toc-sev" style="background:{c}">{sev}</span>'
        '<a href="#finding-{fid}">{title}</a></li>'.format(
            c=SEVERITY_COLORS.get(_sev_of(f), "#888"), sev=_sev_of(f), fid=f.id, title=_h(f.title or ""),
        )
        for f in findings_sorted
    )

    finding_blocks = []
    for idx, f in enumerate(findings_sorted, start=1):
        sev = f.severity.value if hasattr(f.severity, "value") else f.severity
        refs = "".join(f'<li><a href="{r}">{r}</a></li>' for r in (f.references or []))
        compliance_html = ""
        if include_compliance:
            bb_mapping = get_compliance_mapping(f.owasp_category)
            pci_mapping = get_pci_dss_mapping(f.owasp_category)
            compliance_html = f"""
            <div class="compliance-box">
                <strong>Bangladesh Bank ICT Security Guideline v4.0 (2023) cross-reference</strong>
                <p><b>Control area:</b> {bb_mapping['control_area']}<br>
                   <b>Reference:</b> {bb_mapping['guideline_reference']}
                   (<a href="{bb_mapping['reference_url']}">source document</a>)<br>
                   <b>Note:</b> {bb_mapping['note']}</p>
                <strong>PCI DSS v4.0 cross-reference</strong>
                <p><b>Requirement:</b> {pci_mapping['requirement']}
                   (<a href="{pci_mapping['reference_url']}">source document</a>)<br>
                   <b>Note:</b> {pci_mapping['note']}</p>
            </div>"""

        finding_blocks.append(f"""
        <div class="finding" id="finding-{f.id}">
            <div class="finding-header" style="border-left-color:{SEVERITY_COLORS.get(sev, '#888')}">
                <span class="sev-badge" style="background:{SEVERITY_COLORS.get(sev, '#888')}">{sev}</span>
                <h3>{idx}. {_h(f.title or "")}</h3>
            </div>
            <table class="meta-table">
                <tr><td>Endpoint</td><td>{f.endpoint_method} {f.endpoint_path}</td></tr>
                <tr><td>OWASP Category</td><td>{f.owasp_category}</td></tr>
                <tr><td>CVSS</td><td>{f.cvss_score or 'N/A'}</td></tr>
                <tr><td>Status</td><td>{f.status}</td></tr>
            </table>
            <h4>Description</h4>
            <p>{f.description}</p>
            <h4>Impact</h4>
            <p>{f.impact}</p>
            <h4>Remediation</h4>
            <p>{f.remediation}</p>
            {"<h4>References</h4><ul>" + refs + "</ul>" if refs else ""}
            {compliance_html}
            <details>
                <summary>Evidence</summary>
                <h4>Request</h4>
                <pre>{_escape(f.evidence_request)}</pre>
                <h4>Response</h4>
                <pre>{_escape(f.evidence_response)}</pre>
            </details>
        </div>
        """)

    generated_at = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>API Security Assessment Report - {_h(target.name or "")}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; background: #f5f6f8; color: #222; }}
  .container {{ max-width: 960px; margin: 0 auto; padding: 40px 24px; }}
  .cover {{ background: #12233d; color: #fff; padding: 48px 32px; border-radius: 8px; margin-bottom: 32px; }}
  .cover h1 {{ margin: 0 0 8px; font-size: 26px; }}
  .cover p {{ margin: 4px 0; color: #cfd8e3; }}
  .meta-table {{ width: 100%; border-collapse: collapse; margin: 12px 0 24px; }}
  .meta-table td {{ padding: 8px 12px; border: 1px solid #9aa7b8; }}
  .summary-table {{ width: 100%; border-collapse: collapse; margin: 12px 0 8px; background: #fff; border: 2px solid #12233d; }}
  .summary-table th {{ background: #12233d; color: #fff; text-align: left; padding: 9px 12px; border: 1px solid #12233d; font-size: 13px; }}
  .summary-table td {{ padding: 9px 12px; border: 1px solid #5b6b7f; font-size: 14px; }}
  .summary-table td.num {{ font-weight: 700; text-align: center; width: 90px; }}
  .summary-table tr.total td {{ background: #e8edf3; font-weight: 700; }}
  .sev-cell {{ color: #fff; font-weight: 600; width: 160px; }}
  .table-note {{ font-size: 12px; color: #55606e; margin: 0 0 24px; }}
  .toc {{ padding-left: 28px; }}
  .toc li {{ margin: 5px 0; }}
  .toc-sev {{ display: inline-block; min-width: 84px; text-align: center; color: #fff; padding: 1px 8px; border-radius: 3px; font-size: 11px; font-weight: 700; text-transform: uppercase; margin-right: 10px; }}
  .finding {{ background: #fff; border-radius: 6px; padding: 20px 24px; margin-bottom: 20px; box-shadow: 0 1px 3px rgba(0,0,0,.08); }}
  .finding-header {{ border-left: 6px solid #888; padding-left: 12px; display: flex; align-items: center; gap: 12px; }}
  .finding-header h3 {{ margin: 6px 0; }}
  .sev-badge {{ color: #fff; padding: 3px 10px; border-radius: 3px; font-size: 12px; font-weight: 700; text-transform: uppercase; }}
  h4 {{ margin-bottom: 4px; color: #12233d; }}
  pre {{ background: #1e1e1e; color: #dcdcdc; padding: 12px; overflow-x: auto; border-radius: 4px; font-size: 12px; }}
  .compliance-box {{ background: #eef3f9; border: 1px solid #cdddee; border-radius: 4px; padding: 12px 16px; margin-top: 12px; font-size: 14px; }}
  details summary {{ cursor: pointer; font-weight: 600; margin-top: 12px; }}
</style>
</head>
<body>
<div class="container">
  <div class="cover">
    <h1>API Security Assessment Report</h1>
    <p><b>Target Name:</b> {_h(target.name or "")}</p>
    <p><b>Target URL:</b> {_h(target.base_url or "")}</p>
    <p><b>Scan:</b> {scan.name or scan.id}</p>
    <p><b>Modules run:</b> {', '.join(scan.modules_enabled)}</p>
    <p><b>Generated:</b> {generated_at}</p>
  </div>

  <h2>Executive Summary</h2>
  <table class="summary-table">
    <thead><tr><th>Severity</th><th>Findings</th><th>CVSS v{CVSS_VERSION} Score Range</th><th>Recommended Fix Time</th></tr></thead>
    <tbody>{summary_rows}</tbody>
  </table>
  <p class="table-note">{SUMMARY_FOOTNOTE}</p>

  <h2>Table of Contents</h2>
  <ol class="toc">
    {toc_items}
  </ol>

  <h2>Findings</h2>
  {''.join(finding_blocks) if finding_blocks else '<p>No findings were identified for the modules and endpoints in scope.</p>'}
</div>
</body>
</html>"""


def _sev_of(f) -> str:
    return f.severity.value if hasattr(f.severity, "value") else f.severity


def _escape(text: str) -> str:
    if not text:
        return ""
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
