"""
Strict Pydantic request/response schemas for CyberT API v1.

All request models inherit `StrictRequestModel` (`extra="forbid"`, whitespace stripped)
and use strict primitive/enum validation backed by `app.core.validators`.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

from app.core.validators import (
    ValidationError,
    validate_cron,
    validate_domain,
    validate_host_allowlist,
    validate_ip_cidr_list,
    validate_non_empty,
    validate_port_list,
    validate_report_name,
    validate_url,
)


class StrictRequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ── Allowlisted Enums ─────────────────────────────────────────────────────────

class ScanModeEnum(str, Enum):
    PASSIVE = "passive"
    ACTIVE = "active"


class ScanDepthEnum(str, Enum):
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"
    MAX = "max"


class ModuleNameEnum(str, Enum):
    RECON = "recon"
    PORTS = "ports"
    DAST = "dast"
    CODE = "code"
    API_TEST = "api_test"
    SANDBOX = "sandbox"


class VerificationMethodEnum(str, Enum):
    DNS_TXT = "dns_txt"
    FILE_TOKEN = "file_token"
    SIGNED_AUTH = "signed_auth"


class QuickVerifyMethodEnum(str, Enum):
    DNS_TXT = "dns_txt"
    FILE_TOKEN = "file_token"


class FindingStatusEnum(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    ACCEPTED = "accepted"
    FIXED = "fixed"
    FALSE_POSITIVE = "false_positive"


class HttpMethodEnum(str, Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


class UserRoleEnum(str, Enum):
    ADMIN = "admin"
    OPERATOR = "operator"
    VIEWER = "viewer"


# ── Error envelope ────────────────────────────────────────────────────────────

class ErrorDetailBody(BaseModel):
    code: str
    message: str
    details: Any = None
    request_id: str


class ErrorEnvelope(BaseModel):
    detail: str
    error: ErrorDetailBody


# ── Auth & Signer schemas ─────────────────────────────────────────────────────

class LoginRequest(StrictRequestModel):
    username: StrictStr = Field(..., min_length=2, max_length=64)
    password: StrictStr = Field(..., min_length=1, max_length=1024)


class UserCreateRequest(StrictRequestModel):
    username: StrictStr = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    email: Optional[StrictStr] = Field(default=None, max_length=255)
    password: StrictStr = Field(..., min_length=10, max_length=1024)
    role: UserRoleEnum = Field(default=UserRoleEnum.OPERATOR)


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    username: str
    email: Optional[str]
    role: str
    is_active: bool
    last_login_at: Optional[datetime]
    created_at: datetime


class ApiKeyCreateRequest(StrictRequestModel):
    name: StrictStr = Field(..., min_length=2, max_length=120)
    role: UserRoleEnum = Field(default=UserRoleEnum.OPERATOR)
    ttl_days: Optional[StrictInt] = Field(default=90, ge=1, le=3650)


class ApiKeyRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    key_prefix: str
    role: str
    expires_at: Optional[datetime]
    revoked_at: Optional[datetime]
    last_used_at: Optional[datetime]
    created_at: datetime


class ApiKeyCreatedResponse(ApiKeyRead):
    raw_key: str


class TrustedSignerCreateRequest(StrictRequestModel):
    key_id: StrictStr = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    name: StrictStr = Field(..., min_length=2, max_length=120)
    public_key_pem: StrictStr = Field(..., min_length=32, max_length=4096)


class TrustedSignerRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    key_id: str
    name: str
    algorithm: str
    is_active: bool
    revoked_at: Optional[datetime]
    created_by: str
    created_at: datetime


# ── Target schemas ────────────────────────────────────────────────────────────

class TargetCreate(StrictRequestModel):
    name: StrictStr = Field(..., min_length=1, max_length=255)
    domain: StrictStr = Field(..., min_length=1, max_length=253)
    description: Optional[StrictStr] = Field(default=None, max_length=2000)
    allowed_hosts: List[StrictStr] = Field(default_factory=list, max_length=100)
    allowed_ips: List[StrictStr] = Field(default_factory=list, max_length=100)
    allowed_ports: List[StrictInt] = Field(default=[80, 443], max_length=200)
    allow_internal: StrictBool = False
    rate_limit_rps: Optional[StrictFloat | StrictInt] = Field(default=None, ge=0.1, le=50.0)
    asset_criticality: StrictInt = Field(default=3, ge=1, le=5)
    verification_method: VerificationMethodEnum = Field(default=VerificationMethodEnum.DNS_TXT)

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return validate_non_empty(v, "Target name", max_len=255, reject_null_words=True)

    @field_validator("domain")
    @classmethod
    def check_domain(cls, v: str) -> str:
        return validate_domain(v, allow_wildcard=False)

    @field_validator("allowed_hosts")
    @classmethod
    def check_allowed_hosts(cls, v: List[str]) -> List[str]:
        return validate_host_allowlist(v)

    @field_validator("allowed_ips")
    @classmethod
    def check_allowed_ips(cls, v: List[str]) -> List[str]:
        return validate_ip_cidr_list(v)

    @field_validator("allowed_ports")
    @classmethod
    def check_allowed_ports(cls, v: List[int]) -> List[int]:
        return validate_port_list(v)


class TargetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    owner_id: Optional[uuid.UUID] = None
    name: str
    domain: str
    description: Optional[str]
    status: str
    verification_method: Optional[str]
    verification_token: Optional[str]
    verified_at: Optional[datetime]
    verification_expires_at: Optional[datetime] = None
    crypto_verified: bool = False
    allowed_hosts: List[str]
    allowed_ips: List[str]
    allowed_ports: List[int]
    allow_internal: bool
    asset_criticality: int
    rate_limit_rps: Optional[float]
    created_at: datetime
    updated_at: datetime


class TargetVerifyRequest(StrictRequestModel):
    method: VerificationMethodEnum


class TargetRevokeRequest(StrictRequestModel):
    reason: StrictStr = Field(..., min_length=3, max_length=500)


# ── Scan schemas ──────────────────────────────────────────────────────────────

class ScanCreate(StrictRequestModel):
    target_id: uuid.UUID
    mode: ScanModeEnum = Field(default=ScanModeEnum.PASSIVE)
    modules: List[ModuleNameEnum] = Field(default=[ModuleNameEnum.RECON], min_length=1, max_length=6)
    config: Dict[str, Any] = Field(default_factory=dict)
    active_confirmed: StrictBool = Field(
        default=False,
        description="Must be True when mode=active. Explicit operator confirmation.",
    )

    @model_validator(mode="after")
    def active_needs_confirmation(self) -> "ScanCreate":
        if self.mode == ScanModeEnum.ACTIVE and not self.active_confirmed:
            raise ValueError(
                "active_confirmed must be True to run an active scan. "
                "Active scans send probes to the target — confirm you have authorization."
            )
        if "target_url" in self.config and self.config["target_url"] is not None:
            validate_url(str(self.config["target_url"]))
        if "depth" in self.config and self.config["depth"] not in ("quick", "standard", "deep", "max"):
            raise ValueError("config.depth must be one of quick, standard, deep, max.")
        return self


class ScanRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_id: uuid.UUID
    owner_id: Optional[uuid.UUID] = None
    mode: str
    modules: List[str]
    module_results: Dict[str, Any] = Field(default_factory=dict)
    status: str
    active_confirmed: bool
    cancel_requested: bool = False
    finding_count: int
    critical_count: int
    high_count: int
    queued_at: datetime
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    error_message: Optional[str]


# ── Quick Scan / Code Scan / API Test / Schedule schemas ──────────────────────

class QuickScanRequest(StrictRequestModel):
    url: StrictStr = Field(..., min_length=8, max_length=2048)
    depth: ScanDepthEnum = Field(default=ScanDepthEnum.STANDARD)
    output_name: StrictStr = Field(default="scan-report", min_length=1, max_length=100)
    authorized: StrictBool = Field(
        ...,
        description="Explicit operator authorization confirmation (required: true).",
    )
    target_id: Optional[uuid.UUID] = None
    verification_method: Optional[QuickVerifyMethodEnum] = None

    @field_validator("url")
    @classmethod
    def check_url(cls, v: str) -> str:
        return validate_url(v)

    @field_validator("output_name")
    @classmethod
    def check_output_name(cls, v: str) -> str:
        return validate_report_name(v)


class QuickScanResponse(BaseModel):
    scan_id: uuid.UUID
    target_id: uuid.UUID
    url: str
    depth: str
    status: str
    finding_count: int
    critical_count: int
    high_count: int
    html_report_path: str
    json_report_path: str


class GitCodeScanRequest(StrictRequestModel):
    git_url: StrictStr = Field(..., min_length=4, max_length=2048)
    name: StrictStr = Field(default="git-repo", min_length=1, max_length=120)

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return validate_non_empty(v, "Repository name", max_len=120, reject_null_words=True)


class CodeScanResponse(BaseModel):
    scan_id: uuid.UUID
    target_id: uuid.UUID
    status: str
    finding_count: int
    critical_count: int
    high_count: int


class ImportSpecRequest(StrictRequestModel):
    spec_text: StrictStr = Field(..., min_length=2, max_length=2_000_000)
    base_url: StrictStr = Field(default="", max_length=2048)

    @field_validator("base_url")
    @classmethod
    def check_base_url(cls, v: str) -> str:
        if not v:
            return ""
        return validate_url(v)


class RepeatRequest(StrictRequestModel):
    method: HttpMethodEnum = Field(default=HttpMethodEnum.GET)
    url: StrictStr = Field(..., min_length=8, max_length=2048)
    headers: Dict[StrictStr, StrictStr] = Field(default_factory=dict)
    query_params: Dict[StrictStr, StrictStr] = Field(default_factory=dict)
    body: Optional[Any] = None
    target_id: Optional[uuid.UUID] = None

    @field_validator("url")
    @classmethod
    def check_url(cls, v: str) -> str:
        return validate_url(v)


class ApiTestRunRequest(StrictRequestModel):
    target_id: uuid.UUID
    target_url: StrictStr = Field(..., min_length=8, max_length=2048)
    endpoints: List[Dict[str, Any]] = Field(default_factory=list, max_length=200)
    rate_limit_url: Optional[StrictStr] = Field(default=None, max_length=2048)
    rate_limit_burst: StrictInt = Field(default=8, ge=2, le=200)
    token_url: Optional[StrictStr] = Field(default=None, max_length=2048)
    sample_tokens: List[StrictStr] = Field(default_factory=list, max_length=50)
    authz_matrix: Optional[Dict[str, Any]] = None
    active_confirmed: StrictBool = False

    @field_validator("target_url", "rate_limit_url", "token_url")
    @classmethod
    def check_urls(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return validate_url(v)


class ScheduleCreate(StrictRequestModel):
    name: StrictStr = Field(..., min_length=1, max_length=255)
    target_id: uuid.UUID
    cron_expression: StrictStr = Field(..., min_length=9, max_length=100)
    mode: ScanModeEnum = Field(default=ScanModeEnum.PASSIVE)
    modules: List[ModuleNameEnum] = Field(
        default=[ModuleNameEnum.RECON, ModuleNameEnum.PORTS],
        min_length=1,
        max_length=6,
    )
    config: Dict[str, Any] = Field(default_factory=dict)
    active_confirmed: StrictBool = False

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return validate_non_empty(v, "Schedule name", max_len=255, reject_null_words=True)

    @field_validator("cron_expression")
    @classmethod
    def check_cron(cls, v: str) -> str:
        return validate_cron(v)


class SchedulePatch(StrictRequestModel):
    enabled: Optional[StrictBool] = None
    cron_expression: Optional[StrictStr] = Field(default=None, min_length=9, max_length=100)
    name: Optional[StrictStr] = Field(default=None, min_length=1, max_length=255)

    @field_validator("cron_expression")
    @classmethod
    def check_cron(cls, v: Optional[str]) -> Optional[str]:
        return validate_cron(v) if v is not None else None

    @field_validator("name")
    @classmethod
    def check_name(cls, v: Optional[str]) -> Optional[str]:
        return validate_non_empty(v, "Schedule name", max_len=255, reject_null_words=True) if v is not None else None


class ScheduleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    owner_id: Optional[uuid.UUID] = None
    name: str
    target_id: uuid.UUID
    cron_expression: str
    mode: str
    modules: List[str]
    config: Dict[str, Any]
    active_confirmed: bool
    enabled: bool
    last_run_at: Optional[datetime]
    next_run_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime


# ── Finding schemas ───────────────────────────────────────────────────────────

class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    target_id: uuid.UUID
    module: str
    source_tool: Optional[str]
    title: str
    category: str
    severity_raw: str
    cwe_ids: List[int]
    cve_ids: List[str]
    owasp_top10: Optional[str]
    nist_controls: List[str]
    asvs_refs: List[str] = Field(default_factory=list)
    url: Optional[str]
    param: Optional[str]
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    port: Optional[int]
    confirmed: bool
    exploitability_score: Optional[float] = None
    exposure_score: Optional[float] = None
    cvss_score: Optional[float] = None
    epss_score: Optional[float] = None
    kev_listed: bool = False
    risk_score: Optional[float]
    status: str
    false_positive_reason: Optional[str] = None
    operator_notes: Optional[str] = None
    status_history: List[Dict[str, Any]] = Field(default_factory=list)
    remediation_summary: Optional[str]
    remediation_references: List[str] = Field(default_factory=list)
    created_at: datetime


class FindingStatusUpdate(StrictRequestModel):
    status: FindingStatusEnum
    false_positive_reason: Optional[StrictStr] = Field(default=None, max_length=1000)
    operator_notes: Optional[StrictStr] = Field(default=None, max_length=2000)


# ── Audit & Upload schemas ────────────────────────────────────────────────────

class AuditLogRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: Optional[uuid.UUID]
    target_id: Optional[uuid.UUID]
    action: str
    actor: str
    ip_address: Optional[str] = None
    status: str = "success"
    details: dict
    created_at: datetime


class AuthDocumentUploadResponse(BaseModel):
    target_id: uuid.UUID
    status: str
    crypto_verified: bool
    storage_ref: str
    sha256: Optional[str] = None
    message: str
