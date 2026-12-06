"""
Compliance mapping: OWASP API Security Top 10 (2023) -> Bangladesh Bank
"Guideline on ICT Security" version 4.0 (2023) control areas.

IMPORTANT: This mapping references the *chapter/control-area level* of the
BB ICT Security Guideline v4.0 (2023) - e.g. "Application Security",
"Vulnerability Assessment and Penetration Testing (VAPT)", "Risk Management",
"Access Control". These names are drawn from the guideline's published table
of contents. Exact clause numbers (e.g. "6.4.5") vary slightly between the
draft and final circulars your bank received - verify the precise clause
reference against your organization's current copy of the guideline before
citing it in a formal audit or regulatory submission. Treat this file as a
starting cross-reference to speed up compliance write-ups, not as a
certified legal mapping.
"""

BB_ICT_MAPPING = {
    "API1:2023 Broken Object Level Authorization": {
        "control_area": "Access Control / Application Security",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Access Control & Application Security chapters",
        "note": "Ties to the requirement that access to customer data/transactions be restricted to authorized, authenticated parties only.",
    },
    "API2:2023 Broken Authentication": {
        "control_area": "Access Control / Authentication Management",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Access Control chapter (authentication requirements for online transactions)",
        "note": "Directly relevant to the guideline's requirement that customers/users be adequately authenticated before access to online transactions is granted.",
    },
    "API3:2023 Broken Object Property Level Authorization": {
        "control_area": "Application Security / Data Protection",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Application Security & Data Protection chapters",
        "note": "Relevant to protection of sensitive/confidential customer data processed by systems.",
    },
    "API4:2023 Unrestricted Resource Consumption": {
        "control_area": "Application Security / Capacity & Availability Management",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - ICT Service Delivery Management chapter",
        "note": "Ties to availability/resilience expectations for critical banking systems.",
    },
    "API5:2023 Broken Function Level Authorization": {
        "control_area": "Access Control",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Access Control chapter (role-based/least-privilege access)",
        "note": "Relates to segregation of duties and least-privilege access enforcement.",
    },
    "API6:2023 Unrestricted Access to Sensitive Business Flows": {
        "control_area": "Application Security / Fraud Risk Management",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Application Security chapter",
        "note": "May also intersect with Bangladesh Bank's e-banking/fraud risk management circulars depending on the business flow affected.",
    },
    "API7:2023 Server Side Request Forgery": {
        "control_area": "Network Security / Application Security",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Network Security & Application Security chapters",
        "note": "Relevant to network segmentation controls between application, database, and internal/management networks.",
    },
    "API8:2023 Security Misconfiguration": {
        "control_area": "Configuration & Patch Management",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Patch Management / Configuration Management sections",
        "note": "Directly relevant to hardening and configuration baseline requirements referenced in the guideline.",
    },
    "API9:2023 Improper Inventory Management": {
        "control_area": "Asset Management",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Asset Management chapter (asset inventory review)",
        "note": "The guideline requires the asset inventory to be reviewed at least once a year; undocumented/shadow API versions are a gap against this control.",
    },
    "API10:2023 Unsafe Consumption of APIs": {
        "control_area": "Third-Party / Vendor Risk Management",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Outsourcing/Third-Party Risk Management chapter",
        "note": "Relevant when the API under test consumes third-party or partner APIs without adequate validation.",
    },
    "Injection (signature-based; supplements OWASP API Top 10)": {
        "control_area": "Application Security",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Application Security chapter; also referenced under Vulnerability Assessment and Penetration Testing (VAPT)",
        "note": "Injection findings should be included in the periodic VAPT reporting required by the guideline.",
    },
    "PCI DSS: Cardholder Data Exposure": {
        "control_area": "Data Protection / Application Security",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Data Protection & Application Security chapters (protection of sensitive customer/payment data)",
        "note": "Card/payment data exposure findings are directly relevant to the guideline's data protection requirements, independent of and in addition to PCI DSS itself.",
    },
}

# Official source document - the full PDF for the exact clause-level text.
BB_ICT_REFERENCE_URL = "https://www.bb.org.bd/aboutus/regulationguideline/brpd/jun192023_ictsecurityv4.pdf"


def get_compliance_mapping(owasp_category: str) -> dict:
    mapping = BB_ICT_MAPPING.get(owasp_category, {
        "control_area": "General ICT Security",
        "guideline_reference": "Guideline on ICT Security v4.0 (2023) - Vulnerability Assessment and Penetration Testing (VAPT)",
        "note": "No specific control-area mapping defined for this finding category; review manually.",
    })
    return {**mapping, "reference_url": BB_ICT_REFERENCE_URL}
