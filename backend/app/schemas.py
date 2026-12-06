from typing import Optional, List, Dict, Any
from datetime import datetime
from pydantic import BaseModel, EmailStr


# --- Auth (tool login) ---
class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


# --- Target auth config ---
class TargetAuthConfigIn(BaseModel):
    auth_type: str = "none"
    api_key_location: Optional[str] = "header"
    api_key_name: Optional[str] = "X-API-Key"
    api_key_value: Optional[str] = ""
    static_token: Optional[str] = ""
    cookie_name: Optional[str] = ""
    basic_username: Optional[str] = ""
    basic_password: Optional[str] = ""
    login_url: Optional[str] = ""
    login_method: Optional[str] = "POST"
    login_body_template: Optional[Dict[str, Any]] = {}
    login_username: Optional[str] = ""
    login_password: Optional[str] = ""
    token_extract_path: Optional[str] = ""
    token_inject_as: Optional[str] = "bearer"
    token_inject_header_name: Optional[str] = "Authorization"
    jwt_secret: Optional[str] = ""
    jwt_algorithm: Optional[str] = "HS256"
    jwt_payload: Optional[Dict[str, Any]] = {}
    jwt_secret_base64: Optional[bool] = False
    jwt_inject_header_name: Optional[str] = "Authorization"
    oauth2_token_url: Optional[str] = ""
    oauth2_client_id: Optional[str] = ""
    oauth2_client_secret: Optional[str] = ""
    oauth2_scope: Optional[str] = ""
    oauth2_header_prefix: Optional[str] = "Bearer"


class TargetAuthConfigOut(TargetAuthConfigIn):
    id: str

    class Config:
        from_attributes = True


# --- Targets ---
class TargetCreate(BaseModel):
    name: str
    base_url: str
    description: Optional[str] = ""


class TargetUpdate(BaseModel):
    """All fields optional - only the ones sent are changed."""
    name: Optional[str] = None
    base_url: Optional[str] = None
    description: Optional[str] = None


class TargetOut(BaseModel):
    id: str
    name: str
    base_url: str
    description: str
    auth_config: Optional[TargetAuthConfigOut] = None
    # Filled in by GET /targets (list) for the Targets page cards; 0 / None elsewhere.
    endpoint_count: int = 0
    scan_count: int = 0
    finding_count: int = 0
    last_scan_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# --- Endpoints ---
class EndpointOut(BaseModel):
    id: str
    method: str
    path: str
    summary: str
    parameters: List[Any] = []
    request_body_schema: Dict[str, Any] = {}
    tags: List[str] = []
    source: str

    class Config:
        from_attributes = True


class ImportSpecRequest(BaseModel):
    target_id: str
    spec_type: str  # "openapi" | "postman"
    spec_content: str  # raw JSON/YAML text


class ImportSpecUrlRequest(BaseModel):
    target_id: str
    spec_type: str  # "openapi" | "postman"
    url: str


# --- Test suites ---
class TestSuiteCreate(BaseModel):
    name: str
    description: Optional[str] = ""
    modules: List[str]


class TestSuiteOut(BaseModel):
    id: str
    name: str
    description: str
    modules: List[str]
    created_at: datetime

    class Config:
        from_attributes = True


# --- Scans ---
class ScanCreate(BaseModel):
    target_id: str
    name: Optional[str] = ""
    modules_enabled: List[str] = []
    test_suite_id: Optional[str] = None
    endpoint_ids: Optional[List[str]] = None  # if None, scan all endpoints


class BulkScanCreate(BaseModel):
    target_ids: List[str]
    name: Optional[str] = ""
    modules_enabled: List[str] = []
    test_suite_id: Optional[str] = None


class ScanOut(BaseModel):
    id: str
    target_id: str
    name: str
    status: str
    scan_mode: Optional[str] = "regular"
    modules_enabled: List[str]
    test_suite_id: Optional[str] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    created_at: datetime
    requests_sent: int
    error_message: str

    class Config:
        from_attributes = True


# --- Findings ---
class FindingOut(BaseModel):
    id: str
    scan_id: str
    module: str
    owasp_category: str
    title: str
    severity: str
    cvss_score: str
    endpoint_method: str
    endpoint_path: str
    description: str
    impact: str
    remediation: str
    references: List[str] = []
    evidence_request: str
    evidence_response: str
    status: str
    created_at: datetime

    class Config:
        from_attributes = True


class FindingUpdate(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None


# --- Manual / Repeater ---
class ManualFileField(BaseModel):
    field: str
    filename: str = "file"
    content_base64: str
    content_type: str = "application/octet-stream"


class ManualRequestIn(BaseModel):
    target_id: Optional[str] = None
    method: str
    url: str
    headers: Dict[str, str] = {}
    body: Optional[str] = ""
    body_mode: str = "raw"              # "raw" (existing text body) | "formdata" (multipart with real files)
    form_fields: Dict[str, str] = {}    # non-file fields, only used when body_mode == "formdata"
    files: List[ManualFileField] = []   # file fields, only used when body_mode == "formdata"
    use_target_auth: bool = False
    label: Optional[str] = ""
    follow_redirects: bool = False
    timeout: int = 30            # seconds, clamped to 1..120
    refresh_auth: bool = False   # force a fresh login_flow/oauth2 resolution, bypassing the cache


class ManualRequestOut(BaseModel):
    id: str
    method: str
    url: str
    request_headers: Dict[str, Any]
    request_body: str
    response_status: Optional[int]
    response_headers: Dict[str, Any]
    response_body: str
    response_time_ms: Optional[int]
    created_at: datetime
    label: str
    target_id: Optional[str] = None
    # Only filled in by POST /manual/send (not stored in history):
    response_headers_list: Optional[List[List[str]]] = None   # keeps duplicates, e.g. Set-Cookie
    response_size: Optional[int] = None                       # bytes
    response_truncated: Optional[bool] = None
    reason: Optional[str] = None
    http_version: Optional[str] = None
    sent_url: Optional[str] = None                            # final URL incl. injected auth query params
    sent_headers: Optional[List[List[str]]] = None            # headers as actually sent on the wire
    redirects: Optional[List[str]] = None
    auth_from_cache: Optional[bool] = None   # True = reused a recent login, False = logged in for this request

    class Config:
        from_attributes = True
