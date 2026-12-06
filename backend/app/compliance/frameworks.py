"""
Additional compliance frameworks, mapped to our finding categories
(OWASP API Security Top 10 2023 + Injection + Cardholder Data Exposure).

Same caveat as the Bangladesh Bank / PCI DSS mappings: this is a control-level
cross-reference to speed up compliance write-ups. It is not an audit or a
certification - a DAST scan only observes what is reachable over HTTP, and
every framework below also covers policy, people and process controls that no
scanner can verify. Verify exact control wording against the official source
before citing it formally.

Every finding is mapped through its `owasp_category`, so any new finding from
any target or module is picked up automatically - nothing here is tied to a
specific target, endpoint or scan.
"""

# Short keys for the finding categories, to keep the tables below readable.
BOLA = "API1:2023 Broken Object Level Authorization"
AUTH = "API2:2023 Broken Authentication"
BOPLA = "API3:2023 Broken Object Property Level Authorization"
RESOURCE = "API4:2023 Unrestricted Resource Consumption"
BFLA = "API5:2023 Broken Function Level Authorization"
FLOWS = "API6:2023 Unrestricted Access to Sensitive Business Flows"
SSRF = "API7:2023 Server Side Request Forgery"
MISCONFIG = "API8:2023 Security Misconfiguration"
INVENTORY = "API9:2023 Improper Inventory Management"
UNSAFE = "API10:2023 Unsafe Consumption of APIs"
INJECTION = "Injection (signature-based; supplements OWASP API Top 10)"
CARD = "PCI DSS: Cardholder Data Exposure"


def _m(control, note):
    return {"requirement": control, "note": note}


FRAMEWORKS = {
    # ── ISO/IEC 27001:2022 - Annex A ────────────────────────────────────
    "iso_27001": {
        "label": "ISO/IEC 27001:2022 (Annex A)",
        "reference_url": "https://www.iso.org/standard/27001",
        "reference_label": "ISO/IEC 27001:2022 Annex A",
        "default": _m("A.8.8 Management of technical vulnerabilities",
                      "No specific control mapping defined for this finding category; review manually against Annex A."),
        "mapping": {
            BOLA: _m("A.8.3 Information access restriction", "Access to information must be restricted per the access control policy; object-level gaps let users read other users' records."),
            AUTH: _m("A.8.5 Secure authentication", "Authentication mechanisms must be implemented securely; weak or missing API authentication is a direct gap."),
            BOPLA: _m("A.8.3 Information access restriction", "Property-level exposure or mass assignment bypasses restrictions on which data fields a user may read or change."),
            RESOURCE: _m("A.8.6 Capacity management", "Missing rate/resource limits put availability of the service at risk."),
            BFLA: _m("A.8.2 Privileged access rights", "Administrative functions reachable by standard users violate allocation and use of privileged access."),
            FLOWS: _m("A.8.26 Application security requirements", "Abusable business flows indicate security requirements were not defined for the application."),
            SSRF: _m("A.8.22 Segregation of networks", "SSRF can be used to reach internal network segments that should not be reachable from the internet-facing API."),
            MISCONFIG: _m("A.8.9 Configuration management", "Directly relevant: security configurations (headers, banners, defaults) must be established, documented and reviewed."),
            INVENTORY: _m("A.5.9 Inventory of information and other associated assets", "Undocumented or deprecated API versions are assets missing from the inventory."),
            UNSAFE: _m("A.5.21 Managing information security in the ICT supply chain", "Trusting third-party API responses without validation is a supply-chain risk."),
            INJECTION: _m("A.8.28 Secure coding", "Injection flaws indicate secure coding principles (input validation) were not applied."),
            CARD: _m("A.8.24 Use of cryptography / A.8.11 Data masking", "Unmasked card data in responses breaks data masking and protection requirements."),
        },
    },

    # ── CIS Critical Security Controls v8.1 ─────────────────────────────
    "cis_controls": {
        "label": "CIS Critical Security Controls v8.1",
        "reference_url": "https://www.cisecurity.org/controls/v8-1",
        "reference_label": "CIS Controls v8.1",
        "default": _m("Control 18: Penetration Testing", "No specific control mapping defined for this finding category; review manually."),
        "mapping": {
            BOLA: _m("Control 6: Access Control Management", "Object-level authorization is part of establishing and enforcing access to enterprise data."),
            AUTH: _m("Control 5: Account Management", "Credential and authentication handling for user, service and API accounts."),
            BOPLA: _m("Control 3: Data Protection", "Excessive data exposure and unprotected properties are data-protection failures."),
            RESOURCE: _m("Control 16: Application Software Security", "Resource limits and availability safeguards belong to secure application design."),
            BFLA: _m("Control 6: Access Control Management", "Role-based access: functions must be restricted to the roles that need them."),
            FLOWS: _m("Control 16: Application Software Security", "Business-logic abuse is addressed through secure application design and testing."),
            SSRF: _m("Control 12: Network Infrastructure Management", "SSRF is used to cross network boundaries that infrastructure controls are meant to enforce."),
            MISCONFIG: _m("Control 4: Secure Configuration of Enterprise Assets and Software", "Directly relevant: secure baseline configuration of services and software."),
            INVENTORY: _m("Control 2: Inventory and Control of Software Assets", "Every API/software version in production should be inventoried and supported."),
            UNSAFE: _m("Control 15: Service Provider Management", "Third-party API dependencies need to be assessed and their data treated as untrusted."),
            INJECTION: _m("Control 16: Application Software Security", "Input validation and secure coding practices to prevent injection."),
            CARD: _m("Control 3: Data Protection", "Sensitive data must be classified, minimized, masked and protected."),
        },
    },

    # ── NIST Cybersecurity Framework 2.0 ────────────────────────────────
    "nist_csf": {
        "label": "NIST Cybersecurity Framework 2.0",
        "reference_url": "https://www.nist.gov/cyberframework",
        "reference_label": "NIST CSF 2.0",
        "default": _m("ID.RA-01: Vulnerabilities in assets are identified, validated, and recorded", "No specific subcategory mapping defined for this finding category; review manually."),
        "mapping": {
            BOLA: _m("PR.AA-05: Access permissions, entitlements, and authorizations are managed and enforced", "Object-level checks enforce who may access which records."),
            AUTH: _m("PR.AA-03: Users, services, and hardware are authenticated", "Directly relevant to authentication of API callers."),
            BOPLA: _m("PR.DS-01: The confidentiality, integrity, and availability of data-at-rest are protected", "Property-level exposure reveals or allows modification of protected data fields."),
            RESOURCE: _m("PR.IR-04: Adequate resource capacity to ensure availability is maintained", "Missing rate limits threaten availability."),
            BFLA: _m("PR.AA-05: Access permissions, entitlements, and authorizations are managed and enforced", "Least privilege and separation of duties for privileged functions."),
            FLOWS: _m("PR.PS-06: Secure software development practices are integrated", "Business-flow abuse is a design-level weakness."),
            SSRF: _m("PR.IR-01: Networks and environments are protected from unauthorized logical access", "SSRF defeats network segmentation from the application layer."),
            MISCONFIG: _m("PR.PS-01: Configuration management practices are established and applied", "Directly relevant: hardening and configuration baselines."),
            INVENTORY: _m("ID.AM-02: Inventories of software, services, and systems are maintained", "Unknown API versions and endpoints are missing from the inventory."),
            UNSAFE: _m("GV.SC: Cybersecurity Supply Chain Risk Management", "Third-party API consumption introduces supply-chain risk."),
            INJECTION: _m("PR.PS-06: Secure software development practices are integrated", "Injection flaws point to missing input-validation practices."),
            CARD: _m("PR.DS-01 / PR.DS-02: Data-at-rest and data-in-transit are protected", "Cardholder data must be protected wherever it is stored or returned."),
        },
    },

    # ── NIST SP 800-53 Rev. 5 ───────────────────────────────────────────
    "nist_800_53": {
        "label": "NIST SP 800-53 Rev. 5",
        "reference_url": "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
        "reference_label": "NIST SP 800-53 Rev. 5",
        "default": _m("RA-5: Vulnerability Monitoring and Scanning", "No specific control mapping defined for this finding category; review manually."),
        "mapping": {
            BOLA: _m("AC-3: Access Enforcement", "Authorizations must be enforced on every object access."),
            AUTH: _m("IA-2 / IA-5: Identification and Authentication, Authenticator Management", "Directly relevant to authentication strength and credential handling."),
            BOPLA: _m("AC-3: Access Enforcement", "Field-level access must be enforced as well as record-level access."),
            RESOURCE: _m("SC-5: Denial-of-Service Protection", "Protection against resource exhaustion."),
            BFLA: _m("AC-6: Least Privilege", "Users should reach only the functions their role requires."),
            FLOWS: _m("SA-8: Security and Privacy Engineering Principles", "Abusable business flows indicate missing security design principles."),
            SSRF: _m("SC-7: Boundary Protection", "Server-side requests must not cross into protected boundaries."),
            MISCONFIG: _m("CM-6: Configuration Settings", "Directly relevant: secure configuration settings must be established and monitored."),
            INVENTORY: _m("CM-8: System Component Inventory", "Undocumented API versions are missing from the component inventory."),
            UNSAFE: _m("SA-9: External System Services", "Third-party services must be governed and their input validated."),
            INJECTION: _m("SI-10: Information Input Validation", "Directly relevant: input must be validated for correctness and safety."),
            CARD: _m("SC-28 / SC-8: Protection of Information at Rest / Transmission Confidentiality", "Sensitive data must be protected in storage and in responses."),
        },
    },

    # ── SOC 2 Trust Services Criteria ───────────────────────────────────
    "soc2": {
        "label": "SOC 2 (Trust Services Criteria)",
        "reference_url": "https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services",
        "reference_label": "SOC 2 Trust Services Criteria (2017, rev. 2022)",
        "default": _m("CC7.1: Vulnerability detection and monitoring", "No specific criterion mapping defined for this finding category; review manually."),
        "mapping": {
            BOLA: _m("CC6.1: Logical access security", "Logical access controls must restrict access to protected information assets."),
            AUTH: _m("CC6.1 / CC6.2: Logical access security, user registration and authorization", "Authentication of users and services before granting access."),
            BOPLA: _m("C1.1: Confidential information is identified and protected", "Excess data exposure leaks information designated confidential."),
            RESOURCE: _m("A1.1: Capacity management (Availability)", "Capacity and rate limits support availability commitments."),
            BFLA: _m("CC6.3: Role-based access and least privilege", "Privileged functions must be limited by role."),
            FLOWS: _m("CC7.1: Vulnerability detection and monitoring", "Abusable flows are detected through testing and monitoring."),
            SSRF: _m("CC6.6: Protection against external threats at system boundaries", "Boundary protections must stop requests from reaching internal systems."),
            MISCONFIG: _m("CC7.1: Vulnerability detection and monitoring (configuration)", "Directly relevant: configuration baselines and detection of deviations."),
            INVENTORY: _m("CC6.1: Logical access security (asset inventory)", "Information assets, including API versions, must be identified and managed."),
            UNSAFE: _m("CC9.2: Vendor and business partner risk", "Third-party dependencies are assessed and monitored."),
            INJECTION: _m("CC8.1: Change management / secure development", "Secure development practices should prevent injection flaws reaching production."),
            CARD: _m("C1.1 / CC6.7: Confidential information and restricted data transmission", "Card data must be protected when stored or transmitted."),
        },
    },

    # ── OWASP ASVS 4.0.3 ────────────────────────────────────────────────
    "owasp_asvs": {
        "label": "OWASP ASVS 4.0.3",
        "reference_url": "https://owasp.org/www-project-application-security-verification-standard/",
        "reference_label": "OWASP Application Security Verification Standard 4.0.3",
        "default": _m("V1: Architecture, Design and Threat Modeling", "No specific chapter mapping defined for this finding category; review manually."),
        "mapping": {
            BOLA: _m("V4.2: Operation Level Access Control", "Direct object reference / IDOR checks belong to operation-level access control."),
            AUTH: _m("V2: Authentication / V3: Session Management", "Directly relevant: credential, token and session verification."),
            BOPLA: _m("V13.2: RESTful Web Service Verification", "Mass assignment and excessive data exposure on REST resources."),
            RESOURCE: _m("V11: Business Logic (anti-automation)", "Rate limiting and anti-automation against resource abuse."),
            BFLA: _m("V4.1: General Access Control Design", "Function-level access control must be enforced on trusted server-side code."),
            FLOWS: _m("V11: Business Logic", "Business-flow abuse is covered by business logic verification."),
            SSRF: _m("V12.6: SSRF Protection", "Directly relevant: server-side request forgery protection requirements."),
            MISCONFIG: _m("V14: Configuration", "Directly relevant: secure build, dependency and HTTP security header configuration."),
            INVENTORY: _m("V1: Architecture, Design and Threat Modeling", "Component and API inventory is part of the architecture documentation."),
            UNSAFE: _m("V13: API and Web Service Verification", "Responses from external services must be treated as untrusted input."),
            INJECTION: _m("V5.3: Output Encoding and Injection Prevention", "Directly relevant: injection prevention requirements."),
            CARD: _m("V8: Data Protection", "Sensitive data must be classified and protected from exposure."),
        },
    },
}


def get_framework_mapping(framework: str, owasp_category: str) -> dict:
    fw = FRAMEWORKS[framework]
    mapping = fw["mapping"].get(owasp_category, fw["default"])
    return {**mapping, "reference_url": fw["reference_url"], "reference_label": fw["reference_label"]}
