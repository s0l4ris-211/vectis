import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    Column, String, Text, DateTime, ForeignKey, Enum, Boolean, Integer, JSON
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from .database import Base


def gen_uuid():
    return str(uuid.uuid4())


class UserRole(str, enum.Enum):
    admin = "admin"
    tester = "tester"
    viewer = "viewer"
    custom = "custom"


class User(Base):
    __tablename__ = "users"
    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    email = Column(String, unique=True, nullable=False, index=True)
    hashed_password = Column(String, nullable=False)
    role = Column(Enum(UserRole), default=UserRole.tester)
    custom_role_id = Column(UUID(as_uuid=False), ForeignKey("custom_roles.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class CustomRole(Base):
    """A named, admin-defined set of permission strings (e.g.
    'targets:read', 'scans:run') - assigned to a User whose role is
    UserRole.custom. Lets an org define roles narrower or differently
    shaped than the three built-in presets (admin/tester/viewer)."""
    __tablename__ = "custom_roles"
    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    name = Column(String, nullable=False)
    description = Column(Text, default="")
    permissions = Column(JSON, default=list)  # list of "resource:action" strings
    created_at = Column(DateTime, default=datetime.utcnow)


class AuditLog(Base):
    """Append-only record of who did what. Written by the audit module
    (app/audit.py) from inside the routes that mutate state - never edited
    or deleted through the API."""
    __tablename__ = "audit_logs"
    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    user_email = Column(String, default="")
    action = Column(String, nullable=False)          # e.g. "target.create", "scan.run", "finding.update"
    resource_type = Column(String, default="")        # e.g. "target", "scan", "finding"
    resource_id = Column(String, default="")
    details = Column(JSON, default=dict)
    ip_address = Column(String, default="")
    status = Column(String, default="success")         # "success" | "denied" | "failed"
    created_at = Column(DateTime, default=datetime.utcnow, index=True)


class ReportRequest(Base):
    """A user (typically a viewer) asking an administrator for a report.
    The admin delivers it out-of-band (e.g. email) and closes the ticket with
    a comment, which is shown back to the requester."""
    __tablename__ = "report_requests"
    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    requester_email = Column(String, index=True, default="")
    status = Column(String, default="open", index=True)      # "open" | "closed"
    created_at = Column(DateTime, default=datetime.utcnow)
    closed_at = Column(DateTime, nullable=True)
    closed_by = Column(String, default="")
    admin_comment = Column(Text, default="")


class AuthType(str, enum.Enum):
    none = "none"
    api_key = "api_key"          # static key in header or query param
    bearer_static = "bearer_static"  # static JWT/bearer token
    basic = "basic"               # username/password sent as HTTP Basic
    login_flow = "login_flow"     # POST credentials to a login endpoint, capture token/cookie
    cookie_static = "cookie_static"
    jwt_bearer = "jwt_bearer"     # generate a JWT locally from a shared secret + payload
    oauth2_client_credentials = "oauth2_client_credentials"  # OAuth2 client_credentials grant


class Target(Base):
    __tablename__ = "targets"
    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    name = Column(String, nullable=False)
    base_url = Column(String, nullable=False)
    description = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow)

    auth_config = relationship("TargetAuthConfig", back_populates="target", uselist=False, cascade="all, delete-orphan")
    endpoints = relationship("Endpoint", back_populates="target", cascade="all, delete-orphan")
    scans = relationship("Scan", back_populates="target", cascade="all, delete-orphan")
    manual_requests = relationship("ManualRequestLog", back_populates="target", cascade="all, delete-orphan")


class TargetAuthConfig(Base):
    __tablename__ = "target_auth_configs"
    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    target_id = Column(UUID(as_uuid=False), ForeignKey("targets.id"), nullable=False)
    auth_type = Column(Enum(AuthType), default=AuthType.none)

    # api_key
    api_key_location = Column(String, default="header")  # header | query
    api_key_name = Column(String, default="X-API-Key")
    api_key_value = Column(String, default="")

    # bearer_static / cookie_static
    static_token = Column(String, default="")
    cookie_name = Column(String, default="")

    # basic
    basic_username = Column(String, default="")
    basic_password = Column(String, default="")

    # login_flow
    login_url = Column(String, default="")
    login_method = Column(String, default="POST")
    login_body_template = Column(JSON, default=dict)   # e.g. {"username": "{{user}}", "password": "{{pass}}"}
    login_username = Column(String, default="")
    login_password = Column(String, default="")
    token_extract_path = Column(String, default="")     # e.g. "access_token" (JSON key) or "Set-Cookie"
    token_inject_as = Column(String, default="bearer")   # bearer | header | cookie
    token_inject_header_name = Column(String, default="Authorization")

    # jwt_bearer (locally generated JWT - no network call)
    jwt_secret = Column(String, default="")
    jwt_algorithm = Column(String, default="HS256")
    jwt_payload = Column(JSON, default=dict)      # e.g. {"sub": "scanner", "role": "user"} - exp is auto-added
    jwt_secret_base64 = Column(Boolean, default=False)
    jwt_inject_header_name = Column(String, default="Authorization")

    # oauth2_client_credentials
    oauth2_token_url = Column(String, default="")
    oauth2_client_id = Column(String, default="")
    oauth2_client_secret = Column(String, default="")
    oauth2_scope = Column(String, default="")
    oauth2_header_prefix = Column(String, default="Bearer")

    target = relationship("Target", back_populates="auth_config")


class Endpoint(Base):
    __tablename__ = "endpoints"
    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    target_id = Column(UUID(as_uuid=False), ForeignKey("targets.id"), nullable=False)
    method = Column(String, nullable=False)
    path = Column(String, nullable=False)
    summary = Column(String, default="")
    parameters = Column(JSON, default=list)     # from OpenAPI: name, in, required, schema
    request_body_schema = Column(JSON, default=dict)
    responses = Column(JSON, default=dict)
    tags = Column(JSON, default=list)
    source = Column(String, default="manual")   # openapi | postman | manual | crawler

    target = relationship("Target", back_populates="endpoints")


class ScanStatus(str, enum.Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class TestSuite(Base):
    """A reusable, named set of scan modules - e.g. 'PCI quarterly baseline' or
    'BOLA + Auth only' - selectable when starting a scan instead of picking
    modules from scratch each time."""
    __tablename__ = "test_suites"
    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    name = Column(String, nullable=False)
    description = Column(Text, default="")
    modules = Column(JSON, default=list)  # list of module keys
    created_at = Column(DateTime, default=datetime.utcnow)


class Scan(Base):
    __tablename__ = "scans"
    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    target_id = Column(UUID(as_uuid=False), ForeignKey("targets.id"), nullable=False)
    test_suite_id = Column(UUID(as_uuid=False), ForeignKey("test_suites.id"), nullable=True)
    name = Column(String, default="")
    scan_mode = Column(String, default="regular", server_default="regular")  # regular | deep | all | custom
    status = Column(Enum(ScanStatus), default=ScanStatus.queued)
    modules_enabled = Column(JSON, default=list)  # list of module keys, e.g. ["bola", "broken_auth"]
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    requests_sent = Column(Integer, default=0)
    error_message = Column(Text, default="")
    # "Clear history, keep findings" hides the scan instead of deleting it:
    # Finding rows cascade-delete with their Scan, so the Scan row must stay.
    archived = Column(Boolean, default=False, server_default="false", nullable=False)

    target = relationship("Target", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")


class Severity(str, enum.Enum):
    critical = "Critical"
    high = "High"
    medium = "Medium"
    low = "Low"
    info = "Informational"


class Finding(Base):
    __tablename__ = "findings"
    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    scan_id = Column(UUID(as_uuid=False), ForeignKey("scans.id"), nullable=False)
    module = Column(String, nullable=False)          # e.g. "bola"
    owasp_category = Column(String, default="")       # e.g. "API1:2023 Broken Object Level Authorization"
    title = Column(String, nullable=False)
    severity = Column(Enum(Severity), default=Severity.medium)
    cvss_score = Column(String, default="")
    endpoint_method = Column(String, default="")
    endpoint_path = Column(String, default="")
    description = Column(Text, default="")
    impact = Column(Text, default="")
    remediation = Column(Text, default="")
    references = Column(JSON, default=list)
    evidence_request = Column(Text, default="")
    evidence_response = Column(Text, default="")
    status = Column(String, default="open")           # open | accepted_risk | false_positive | fixed
    created_at = Column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="findings")


class ManualRequestLog(Base):
    """History for the manual testing workspace (repeater)."""
    __tablename__ = "manual_requests"
    id = Column(UUID(as_uuid=False), primary_key=True, default=gen_uuid)
    target_id = Column(UUID(as_uuid=False), ForeignKey("targets.id"), nullable=True)
    method = Column(String, nullable=False)
    url = Column(String, nullable=False)
    request_headers = Column(JSON, default=dict)
    request_body = Column(Text, default="")
    response_status = Column(Integer, nullable=True)
    response_headers = Column(JSON, default=dict)
    response_body = Column(Text, default="")
    response_time_ms = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    target = relationship("Target", back_populates="manual_requests")
    label = Column(String, default="")


class IntegrationSettings(Base):
    """Singleton row (id is always 'default') holding integration config so
    the UI doesn't need the DefectDojo API key re-entered on every push."""
    __tablename__ = "integration_settings"
    id = Column(String, primary_key=True, default="default")
    defectdojo_url = Column(String, default="")
    defectdojo_api_key = Column(String, default="")
    defectdojo_engagement_id = Column(Integer, nullable=True)
    defectdojo_verify_tls = Column(Boolean, default=True)
    defectdojo_auto_sync = Column(Boolean, default=False, server_default="false")
