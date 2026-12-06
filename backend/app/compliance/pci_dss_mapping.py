"""
Compliance mapping: our finding categories -> PCI DSS v4.0 requirement
numbers, for organizations that process/store/transmit cardholder data.

IMPORTANT: PCI DSS compliance is validated by a Qualified Security Assessor
(QSA) against the full standard, not by any automated scanner. This mapping
is a control-area-level cross-reference to speed up compliance write-ups -
it is not a substitute for a formal PCI DSS assessment, and passing these
checks does not by itself mean you are PCI DSS compliant (network
segmentation, physical security, policy documentation, and dozens of other
requirements are entirely outside what a DAST tool can observe).

Official source: PCI DSS v4.0 Quick Reference Guide, PCI Security Standards
Council - https://www.pcisecuritystandards.org/documents/PCIDSS_QRGv3.pdf
"""

PCI_DSS_REFERENCE_URL = "https://www.pcisecuritystandards.org/documents/PCIDSS_QRGv3.pdf"

# The 12 core PCI DSS v4.0 requirements, grouped into their 6 goals - used
# as the target of each mapping entry below.
PCI_DSS_MAPPING = {
    "API1:2023 Broken Object Level Authorization": {
        "requirement": "Requirement 7: Restrict access to system components and cardholder data by business need to know",
        "note": "An object-level authorization gap can let an authenticated user retrieve other cardholders' account/transaction data they have no business need to access.",
    },
    "API2:2023 Broken Authentication": {
        "requirement": "Requirement 8: Identify users and authenticate access to system components",
        "note": "Directly relevant - PCI DSS requires strong authentication for any access to systems in the cardholder data environment.",
    },
    "API3:2023 Broken Object Property Level Authorization": {
        "requirement": "Requirement 3: Protect stored account data",
        "note": "Excessive data exposure or mass assignment on an endpoint that touches account data risks exposing or letting an attacker modify stored cardholder data fields.",
    },
    "API4:2023 Unrestricted Resource Consumption": {
        "requirement": "Requirement 6: Develop and maintain secure systems and software",
        "note": "Availability of payment-processing systems falls under secure software development and operational practices.",
    },
    "API5:2023 Broken Function Level Authorization": {
        "requirement": "Requirement 7: Restrict access to system components and cardholder data by business need to know",
        "note": "Function-level authorization gaps can let a standard user reach administrative payment/refund functions.",
    },
    "API7:2023 Server Side Request Forgery": {
        "requirement": "Requirement 1: Install and maintain network security controls",
        "note": "SSRF can be used to pivot from an internet-facing API into internal network segments that should be isolated from the cardholder data environment.",
    },
    "API8:2023 Security Misconfiguration": {
        "requirement": "Requirement 2: Apply secure configurations to all system components",
        "note": "Directly relevant - default/weak configurations are explicitly in scope of this requirement.",
    },
    "API9:2023 Improper Inventory Management": {
        "requirement": "Requirement 11: Test security of systems and networks regularly",
        "note": "An undocumented/shadow API version is exactly the kind of asset that regular security testing (Req 11) is meant to catch before it becomes an unmonitored gap.",
    },
    "Injection (signature-based; supplements OWASP API Top 10)": {
        "requirement": "Requirement 6: Develop and maintain secure systems and software (Req 6.2.4 - injection flaws)",
        "note": "Injection flaws are explicitly named in PCI DSS's secure software development requirements.",
    },
    "PCI DSS: Cardholder Data Exposure": {
        "requirement": "Requirement 3: Protect stored account data / Requirement 4: Protect cardholder data with strong cryptography during transmission",
        "note": "A response containing an unmasked PAN (primary account number) or a CVV is a direct, high-severity PCI DSS violation - CVV/CVV2 must never be stored or returned after authorization (Req 3.3.1.2), and PANs must be masked when displayed (Req 3.3.1).",
    },
}


def get_pci_dss_mapping(owasp_category: str) -> dict:
    mapping = PCI_DSS_MAPPING.get(owasp_category, {
        "requirement": "Requirement 6: Develop and maintain secure systems and software",
        "note": "No specific requirement mapping defined for this finding category; review manually against the full standard.",
    })
    return {**mapping, "reference_url": PCI_DSS_REFERENCE_URL}
