from typing import List, Optional
import html, re
from pydantic import BaseModel, Field, field_validator

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

def _sanitize_text(v: str) -> str:
    """Strip HTML tags and escape special characters to prevent stored XSS."""
    if not v:
        return v
    # Remove any HTML/script tags
    v = re.sub(r'<[^>]+>', '', v)
    # Escape remaining HTML special characters
    return html.escape(v.strip())


class StatusUpdate(BaseModel):
    status: str
    owner: Optional[str] = "Admin"

class ResponseTrigger(BaseModel):
    force: Optional[bool] = False

class LogEventSchema(BaseModel):
    timestamp: str
    user: str
    ip: str
    action: str
    status: str
    resource: str

class LogBatchSchema(BaseModel):
    events: List[LogEventSchema]

class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., max_length=128)
    display_name: Optional[str] = Field("", max_length=120)

    @field_validator('email', mode='before')
    @classmethod
    def normalize_email(cls, v):
        if isinstance(v, str):
            v = v.strip().lower()
            if not _EMAIL_RE.match(v):
                raise ValueError("Invalid email address")
        return v

    @field_validator('display_name', mode='before')
    @classmethod
    def sanitize_display_name(cls, v):
        if isinstance(v, str):
            return _sanitize_text(v)
        return v

class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., max_length=128)

    @field_validator('email', mode='before')
    @classmethod
    def normalize_email(cls, v):
        return v.strip().lower() if isinstance(v, str) else v

class MfaSetupRequest(BaseModel):
    password: Optional[str] = Field(None, max_length=128)
    code: Optional[str] = Field(None, max_length=16)

class MfaVerifyRequest(BaseModel):
    code: str

class MfaDisableRequest(BaseModel):
    password: str
    code: str

class MfaLoginRequest(BaseModel):
    mfa_token: str
    code: str

class EdrEventSchema(BaseModel):
    hostname: str
    username: str
    timestamp: str
    process_name: str
    parent_process: str
    command_line: str
    pid: int
    sha256: str
    network_connections: Optional[list] = []
    event_type: str

class EdrBatch(BaseModel):
    events: List[EdrEventSchema] = Field(..., max_length=500)

class AssetCreateRequest(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=255)
    ip_address: str = Field(..., min_length=3, max_length=64)
    owner: Optional[str] = Field("Unknown", max_length=120)
    environment: Optional[str] = Field("Production", max_length=64)
    criticality: Optional[str] = Field("Medium", max_length=32)
    asset_type: Optional[str] = Field("server", max_length=64)
    tags: Optional[str] = Field("", max_length=512)

class CaseCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field("", max_length=4000)
    severity: Optional[str] = Field("Medium", max_length=32)
    assigned_to: Optional[str] = Field("Unassigned", max_length=120)

    @field_validator('title', 'description', 'assigned_to', mode='before')
    @classmethod
    def sanitize_fields(cls, v):
        if isinstance(v, str):
            return _sanitize_text(v)
        return v

class CaseUpdateRequest(BaseModel):
    status: Optional[str] = Field(None, max_length=40)
    assigned_to: Optional[str] = Field(None, max_length=120)
    resolution_notes: Optional[str] = Field(None, max_length=4000)
    attachments: Optional[str] = Field(None, max_length=1000)

    @field_validator('status', 'assigned_to', 'resolution_notes', 'attachments', mode='before')
    @classmethod
    def sanitize_fields(cls, v):
        if isinstance(v, str):
            return _sanitize_text(v)
        return v

class CommentCreateRequest(BaseModel):
    comment: str

    @field_validator('comment', mode='before')
    @classmethod
    def sanitize_comment(cls, v):
        if isinstance(v, str):
            return _sanitize_text(v)
        return v

class CopilotChatRequest(BaseModel):
    message: str

class RefreshRequest(BaseModel):
    refresh_token: str

class LogoutRequest(BaseModel):
    refresh_token: Optional[str] = None

class CreateApiKeyRequest(BaseModel):
    name: Optional[str] = Field("Default", max_length=120)
    application_id: Optional[int] = None

class CreateApplicationRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: Optional[str] = Field("", max_length=500)
    environment: Optional[str] = Field("production", max_length=32)

class UpdateApplicationRequest(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    environment: Optional[str] = None
    status: Optional[str] = None

class NotificationPrefsRequest(BaseModel):
    telegram_chat_id: Optional[str] = None
    whatsapp_number: Optional[str] = None
    email_address: Optional[str] = None
    enable_telegram: Optional[bool] = None
    enable_whatsapp: Optional[bool] = None
    enable_email: Optional[bool] = None
    min_severity: Optional[str] = None
    siem_type:   Optional[str] = None
    siem_provider: Optional[str] = None
    siem_url:    Optional[str] = None
    siem_endpoint: Optional[str] = None
    siem_token:  Optional[str] = None
    siem_index:  Optional[str] = None
    enable_siem: Optional[bool] = None


class NotificationTestRequest(BaseModel):
    channel: str

class PlaybookStep(BaseModel):
    type: str
    params: Optional[dict] = {}

class CustomPlaybookRequest(BaseModel):
    name: str
    description: Optional[str] = ""
    enabled: Optional[bool] = True
    trigger_attack_types: Optional[str] = ""
    trigger_min_risk: Optional[float] = 70.0
    trigger_application_id: Optional[int] = None
    steps: List[PlaybookStep] = []

class CustomPlaybookUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    enabled: Optional[bool] = None
    trigger_attack_types: Optional[str] = None
    trigger_min_risk: Optional[float] = None
    trigger_application_id: Optional[int] = None
    steps: Optional[List[PlaybookStep]] = None

class PlaybookDryRunRequest(BaseModel):
    sample_event: dict

class IngestEvent(BaseModel):
    timestamp: str
    user: str
    ip: str
    action: str
    status: str
    resource: str

class IngestBatch(BaseModel):
    events: List[IngestEvent]

class AsmScanRequest(BaseModel):
    target_domain: str

class AsmScheduleRequest(BaseModel):
    target_domain: str
    frequency: Optional[str] = "weekly"


