"""Shared by the HTML and PDF reports: CVSS rating scale and recommended fix times."""

# Latest published CVSS version (FIRST, released 2023-11-01). The qualitative
# rating ranges below are identical in v3.x and v4.0.
CVSS_VERSION = "4.0"

SEVERITY_CVSS_RANGE = {
    "Critical": "9.0 - 10.0",
    "High": "7.0 - 8.9",
    "Medium": "4.0 - 6.9",
    "Low": "0.1 - 3.9",
    "Informational": "0.0 (None)",
}

# Recommended remediation window, counted from the date of the report.
SEVERITY_FIX_TIME = {
    "Critical": "1 - 3 days",
    "High": "Within 1 week",
    "Medium": "Within 1 month",
    "Low": "1 month or more",
    "Informational": "Best effort (no fixed deadline)",
}

SUMMARY_FOOTNOTE = (
    f"Severity ratings follow the CVSS v{CVSS_VERSION} qualitative scale published by FIRST. "
    "Fix times are recommended remediation targets counted from the date of this report."
)
