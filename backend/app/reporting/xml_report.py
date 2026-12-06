from datetime import datetime
from typing import List
from xml.sax.saxutils import escape
from ..models import Finding, Scan, Target
from ..compliance.bb_ict_mapping import get_compliance_mapping
from ..compliance.pci_dss_mapping import get_pci_dss_mapping


def generate_xml_report(scan: Scan, target: Target, findings: List[Finding], include_compliance: bool = True) -> str:
    parts = ['<?xml version="1.0" encoding="UTF-8"?>']
    parts.append("<apisec-dast-report>")
    parts.append(f"  <generated>{datetime.utcnow().isoformat()}Z</generated>")
    parts.append("  <target>")
    parts.append(f"    <name>{escape(target.name)}</name>")
    parts.append(f"    <base_url>{escape(target.base_url)}</base_url>")
    parts.append("  </target>")
    parts.append("  <scan>")
    parts.append(f"    <id>{escape(scan.id)}</id>")
    parts.append(f"    <name>{escape(scan.name or '')}</name>")
    parts.append(f"    <modules>{escape(','.join(scan.modules_enabled))}</modules>")
    parts.append(f"    <requests_sent>{scan.requests_sent}</requests_sent>")
    parts.append("  </scan>")
    parts.append("  <findings>")
    for f in findings:
        sev = f.severity.value if hasattr(f.severity, "value") else f.severity
        parts.append("    <finding>")
        parts.append(f"      <id>{escape(f.id)}</id>")
        parts.append(f"      <title>{escape(f.title)}</title>")
        parts.append(f"      <severity>{escape(sev)}</severity>")
        parts.append(f"      <cvss>{escape(f.cvss_score or '')}</cvss>")
        parts.append(f"      <owasp_category>{escape(f.owasp_category)}</owasp_category>")
        parts.append(f"      <endpoint method=\"{escape(f.endpoint_method)}\">{escape(f.endpoint_path)}</endpoint>")
        parts.append(f"      <description>{escape(f.description)}</description>")
        parts.append(f"      <impact>{escape(f.impact)}</impact>")
        parts.append(f"      <remediation>{escape(f.remediation)}</remediation>")
        parts.append("      <references>")
        for r in (f.references or []):
            parts.append(f"        <reference>{escape(r)}</reference>")
        parts.append("      </references>")
        if include_compliance:
            bb_mapping = get_compliance_mapping(f.owasp_category)
            pci_mapping = get_pci_dss_mapping(f.owasp_category)
            parts.append("      <compliance framework=\"BB-ICT-Security-Guideline-v4.0-2023\">")
            parts.append(f"        <control_area>{escape(bb_mapping['control_area'])}</control_area>")
            parts.append(f"        <reference>{escape(bb_mapping['guideline_reference'])}</reference>")
            parts.append(f"        <reference_url>{escape(bb_mapping['reference_url'])}</reference_url>")
            parts.append("      </compliance>")
            parts.append("      <compliance framework=\"PCI-DSS-v4.0\">")
            parts.append(f"        <requirement>{escape(pci_mapping['requirement'])}</requirement>")
            parts.append(f"        <reference_url>{escape(pci_mapping['reference_url'])}</reference_url>")
            parts.append("      </compliance>")
        parts.append("      <evidence>")
        parts.append(f"        <request><![CDATA[{f.evidence_request or ''}]]></request>")
        parts.append(f"        <response><![CDATA[{f.evidence_response or ''}]]></response>")
        parts.append("      </evidence>")
        parts.append("    </finding>")
    parts.append("  </findings>")
    parts.append("</apisec-dast-report>")
    return "\n".join(parts)
