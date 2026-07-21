from typing import List, Optional
import html, re
from pydantic import BaseModel, field_validator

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
    email: str
    password: str
    display_name: Optional[str] = ""

class LoginRequest(BaseModel):
    email: str
    password: str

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
    events: List[EdrEventSchema]

class AssetCreateRequest(BaseModel):
    hostname: str
    ip_address: str
    owner: Optional[str] = "Unknown"
    environment: Optional[str] = "Production"
    criticality: Optional[str] = "Medium"
    asset_type: Optional[str] = "server"
    tags: Optional[str] = ""

class CaseCreateRequest(BaseModel):
    title: str
    description: Optional[str] = ""
    severity: Optional[str] = "Medium"
    assigned_to: Optional[str] = "Unassigned"

    @field_validator('title', 'description', 'assigned_to', mode='before')
    @classmethod
    def sanitize_fields(cls, v):
        if isinstance(v, str):
            return _sanitize_text(v)
        return v

class CaseUpdateRequest(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[str] = None
    resolution_notes: Optional[str] = None
    attachments: Optional[str] = None

    @field_validator('assigned_to', 'resolution_notes', mode='before')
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
    refresh_token: str

class CreateApiKeyRequest(BaseModel):
    name: Optional[str] = "Default"
    application_id: Optional[int] = None

class CreateApplicationRequest(BaseModel):
    name: str
    description: Optional[str] = ""
    environment: Optional[str] = "production"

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
    siem_url:    Optional[str] = None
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
