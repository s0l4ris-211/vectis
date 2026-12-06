from .bola import BolaModule
from .broken_auth import BrokenAuthModule
from .excessive_data_exposure import ExcessiveDataExposureModule
from .mass_assignment import MassAssignmentModule, BusinessLogicDoSModule
from .rate_limiting import RateLimitingModule
from .bfla import BflaModule
from .ssrf import SsrfModule
from .security_misconfig import SecurityMisconfigModule
from .inventory import InventoryManagementModule
from .injection import InjectionModule
from .card_data_exposure import CardDataExposureModule
from .resource_consumption import UnrestrictedUploadModule

MODULE_REGISTRY = {
    m.key: m for m in [
        BolaModule(),
        BrokenAuthModule(),
        ExcessiveDataExposureModule(),
        MassAssignmentModule(),
        BusinessLogicDoSModule(),
        RateLimitingModule(),
        BflaModule(),
        SsrfModule(),
        SecurityMisconfigModule(),
        InventoryManagementModule(),
        InjectionModule(),
        CardDataExposureModule(),
        UnrestrictedUploadModule(),
    ]
}

# regular = fast baseline, low noise, good for CI/nightly
# deep    = all modules + confirmation retries (lower FP rate, slower)
# all     = all modules, NO confirmation retries (max coverage, more noise)
# custom  = caller-supplied modules_enabled list
SCAN_MODE_PRESETS = {
    "regular": ["bola", "broken_auth", "security_misconfig", "excessive_data_exposure"],
    "deep": list(MODULE_REGISTRY.keys()),
    "all":  list(MODULE_REGISTRY.keys()),
    "custom": [],
}

MODULE_CATEGORIES = {
    "Broken Object Level Authorization (BOLA)": ["bola"],
    "Broken Authentication (BUA)": ["broken_auth"],
    "Broken Object Property Level Authorization": ["excessive_data_exposure", "mass_assignment"],
    "Unrestricted Resource Consumption": ["rate_limiting", "business_logic_dos", "resource_consumption"],
    "Broken Function Level Authorization (BFLA)": ["bfla"],
    "Server Side Request Forgery (SSRF)": ["ssrf"],
    "Security Misconfiguration (SM)": ["security_misconfig"],
    "Improper Inventory/Assets Management (IAM)": ["inventory"],
    "Injection": ["injection"],
    "PCI DSS Cardholder Data": ["card_data_exposure"],
}
