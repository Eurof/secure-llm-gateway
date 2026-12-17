"""Strict Pydantic v2 request, response, security, and analytics schemas."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

PolicyMode = Literal["strict", "balanced", "audit_only"]
PIISeverity = Literal["critical", "high", "medium", "low"]
PIIEntityType = Literal[
    "BANK_CARD",
    "RU_PASSPORT",
    "RU_SNILS",
    "RU_INN",
    "EMAIL",
    "PHONE",
    "FULL_NAME",
]
RoutingTarget = Literal["local", "cloud", "blocked"]
RiskLevel = Literal["critical", "high", "medium", "low", "none"]
GatewayStatus = Literal["completed", "blocked", "rate_limited", "budget_exceeded"]


class GatewayChatRequest(BaseModel):
    """Incoming chat proxy payload from a corporate user."""

    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(..., min_length=1, max_length=128)
    team: str = Field(..., min_length=1, max_length=64)
    prompt: str = Field(..., min_length=1, max_length=32000)
    prefer_local: bool = False
    unmask_response: bool = True
    policy_mode: PolicyMode = "strict"

    @field_validator("user_id")
    @classmethod
    def _validate_user_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("user_id must not be blank")
        return cleaned

    @field_validator("team")
    @classmethod
    def _validate_team(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not cleaned:
            raise ValueError("team must not be blank")
        return cleaned

    @field_validator("prompt")
    @classmethod
    def _validate_prompt(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("prompt must not be blank")
        return value


class PIIEntity(BaseModel):
    """Detected sensitive entity with masked preview and span offsets."""

    model_config = ConfigDict(extra="forbid")

    entity_type: PIIEntityType
    placeholder: str
    masked_preview: str
    start: int = Field(..., ge=0)
    end: int = Field(..., gt=0)
    severity: PIISeverity


class RoutingDecision(BaseModel):
    """Policy router outcome determining local, cloud, or blocked execution."""

    model_config = ConfigDict(extra="forbid")

    target: RoutingTarget
    model_name: str
    reason: str
    risk_level: RiskLevel


class GatewayChatResponse(BaseModel):
    """Full gateway response including sanitized prompt, routing, and quotas."""

    model_config = ConfigDict(extra="forbid")

    request_id: str
    status: GatewayStatus
    sanitized_prompt: str
    final_answer: str
    raw_model_answer: str
    detected_pii: list[PIIEntity] = Field(default_factory=list)
    routing: RoutingDecision
    tokens_in: int = Field(0, ge=0)
    tokens_out: int = Field(0, ge=0)
    estimated_cost_usd: float = Field(0.0, ge=0.0)
    latency_ms: float = Field(0.0, ge=0.0)
    rate_limit_remaining: int = Field(0, ge=0)
    budget_remaining_usd: float = Field(0.0, ge=0.0)


class PIIInspectRequest(BaseModel):
    """Request to inspect and redact text without invoking an LLM."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(..., min_length=1, max_length=32000)

    @field_validator("text")
    @classmethod
    def _validate_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("text must not be blank")
        return value


class PIIInspectResponse(BaseModel):
    """PII inspection output with redacted text and safe entity summaries."""

    model_config = ConfigDict(extra="forbid")

    sanitized_text: str
    detected_pii: list[PIIEntity] = Field(default_factory=list)
    pii_count: int = Field(0, ge=0)
    risk_level: RiskLevel


class TenantPolicy(BaseModel):
    """Per-team quota and current daily consumption."""

    team: str
    daily_budget_usd: float
    rate_limit_per_min: int
    spent_today_usd: float = 0.0
    budget_remaining_usd: float = 0.0


class PolicyRuleDescription(BaseModel):
    """Human-readable summary of a gateway policy mode."""

    policy_mode: PolicyMode
    description: str
    critical_pii_behavior: str
    cloud_allowed: bool


class PoliciesResponse(BaseModel):
    """Active gateway security policies and tenant limits."""

    block_critical_pii_to_cloud: bool
    strict_critical_pii_action: str
    short_prompt_char_threshold: int
    local_model: str
    cloud_model: str
    rules: list[PolicyRuleDescription]
    tenants: list[TenantPolicy]


class AuditLogEntry(BaseModel):
    """Single sanitized audit record stored in SQLite."""

    request_id: str
    timestamp: str
    user_id: str
    team: str
    policy_mode: str
    routing_target: str
    model_name: str
    pii_count: int
    pii_types: list[str]
    risk_level: str
    tokens_in: int
    tokens_out: int
    estimated_cost_usd: float
    latency_ms: float
    status: str
    sanitized_prompt: str


class AuditLogsResponse(BaseModel):
    """Paginated or filtered list of audit log records."""

    total: int
    logs: list[AuditLogEntry]


class TeamAnalytics(BaseModel):
    """Aggregated usage and cost breakdown per team."""

    team: str
    requests: int
    pii_redacted: int
    total_cost_usd: float
    daily_budget_usd: float
    budget_remaining_usd: float


class AnalyticsSummaryResponse(BaseModel):
    """Aggregated gateway telemetry and savings overview."""

    total_requests: int
    completed_requests: int
    blocked_requests: int
    pii_entities_redacted: int
    local_requests: int
    cloud_requests: int
    local_share_pct: float
    cloud_share_pct: float
    total_cost_usd: float
    estimated_cloud_savings_usd: float
    pii_by_type: dict[str, int]
    by_team: list[TeamAnalytics]


class HealthResponse(BaseModel):
    """Service liveness and configuration summary."""

    status: str
    database: str
    llm_mode: str
    local_model: str
    cloud_model: str


class ResetDBResponse(BaseModel):
    """Outcome of resetting demo audit logs and rate-limit events."""

    status: str
    deleted_audit_logs: int
    deleted_rate_limit_events: int
