"""Core gateway orchestrator combining quotas, PII redaction, routing, and audit logging."""

from __future__ import annotations

import logging
import time
import uuid
from datetime import UTC, datetime

from src.config import Settings
from src.llm.client import GatewayLLMClient
from src.schemas import (
    AnalyticsSummaryResponse,
    AuditLogEntry,
    GatewayChatRequest,
    GatewayChatResponse,
    PIIInspectResponse,
    PoliciesResponse,
    ResetDBResponse,
    RoutingDecision,
)
from src.security.pii import PIIRedactor, compute_risk_level
from src.security.router import PolicyRouter
from src.storage.database import GatewayDatabase

logger = logging.getLogger(__name__)


class SecureLLMGateway:
    """Orchestrates enterprise security controls around local and cloud LLM calls."""

    def __init__(
        self,
        *,
        settings: Settings,
        database: GatewayDatabase,
        redactor: PIIRedactor | None = None,
        router: PolicyRouter | None = None,
        llm_client: GatewayLLMClient | None = None,
    ) -> None:
        self.settings = settings
        self.database = database
        self.redactor = redactor or PIIRedactor()
        self.router = router or PolicyRouter(settings)
        self.llm_client = llm_client or GatewayLLMClient(settings)

    def handle_chat(self, request: GatewayChatRequest) -> GatewayChatResponse:
        """Process a chat request through rate limit, budget, PII redaction, routing, and audit."""
        started = time.perf_counter()
        request_id = f"req_{uuid.uuid4().hex[:12]}"
        timestamp = datetime.now(UTC).isoformat()

        # 1. Rate-limit enforcement
        allowed_rate, rate_remaining = self.database.check_and_consume_rate_limit(
            user_id=request.user_id,
            team=request.team,
        )
        tenant = self.database.get_tenant(request.team)

        if not allowed_rate:
            redacted = self.redactor.redact(request.prompt)
            risk_level = compute_risk_level(redacted.entities)
            latency_ms = (time.perf_counter() - started) * 1000.0
            routing = RoutingDecision(
                target="blocked",
                model_name="none",
                reason="rate_limit_exceeded",
                risk_level=risk_level,
            )
            self._log_and_persist(
                request_id=request_id,
                timestamp=timestamp,
                request=request,
                routing=routing,
                pii_count=len(redacted.entities),
                pii_types=[entity.entity_type for entity in redacted.entities],
                tokens_in=0,
                tokens_out=0,
                estimated_cost_usd=0.0,
                cloud_equivalent_cost_usd=0.0,
                latency_ms=latency_ms,
                status="rate_limited",
                sanitized_prompt=redacted.sanitized_text,
            )
            return GatewayChatResponse(
                request_id=request_id,
                status="rate_limited",
                sanitized_prompt=redacted.sanitized_text,
                final_answer=(
                    f"Rate limit exceeded for user '{request.user_id}' in team '{request.team}' "
                    f"(limit: {tenant.rate_limit_per_min} requests/min). Please retry shortly."
                ),
                raw_model_answer="",
                detected_pii=redacted.entities,
                routing=routing,
                tokens_in=0,
                tokens_out=0,
                estimated_cost_usd=0.0,
                latency_ms=round(latency_ms, 2),
                rate_limit_remaining=0,
                budget_remaining_usd=tenant.budget_remaining_usd,
            )

        # 2. Daily budget enforcement
        if tenant.budget_remaining_usd <= 0.0:
            redacted = self.redactor.redact(request.prompt)
            risk_level = compute_risk_level(redacted.entities)
            latency_ms = (time.perf_counter() - started) * 1000.0
            routing = RoutingDecision(
                target="blocked",
                model_name="none",
                reason="daily_budget_exceeded",
                risk_level=risk_level,
            )
            self._log_and_persist(
                request_id=request_id,
                timestamp=timestamp,
                request=request,
                routing=routing,
                pii_count=len(redacted.entities),
                pii_types=[entity.entity_type for entity in redacted.entities],
                tokens_in=0,
                tokens_out=0,
                estimated_cost_usd=0.0,
                cloud_equivalent_cost_usd=0.0,
                latency_ms=latency_ms,
                status="budget_exceeded",
                sanitized_prompt=redacted.sanitized_text,
            )
            return GatewayChatResponse(
                request_id=request_id,
                status="budget_exceeded",
                sanitized_prompt=redacted.sanitized_text,
                final_answer=(
                    f"Daily budget exhausted for team '{request.team}' "
                    f"(${tenant.spent_today_usd:.4f} / ${tenant.daily_budget_usd:.4f})."
                ),
                raw_model_answer="",
                detected_pii=redacted.entities,
                routing=routing,
                tokens_in=0,
                tokens_out=0,
                estimated_cost_usd=0.0,
                latency_ms=round(latency_ms, 2),
                rate_limit_remaining=rate_remaining,
                budget_remaining_usd=0.0,
            )

        # 3. Reversible PII detection & redaction
        redacted = self.redactor.redact(request.prompt)

        # 4. Policy-based routing decision
        routing = self.router.decide(
            sanitized_prompt=redacted.sanitized_text,
            detected_pii=redacted.entities,
            policy_mode=request.policy_mode,
            prefer_local=request.prefer_local,
        )

        if routing.target == "blocked":
            latency_ms = (time.perf_counter() - started) * 1000.0
            self._log_and_persist(
                request_id=request_id,
                timestamp=timestamp,
                request=request,
                routing=routing,
                pii_count=len(redacted.entities),
                pii_types=[entity.entity_type for entity in redacted.entities],
                tokens_in=0,
                tokens_out=0,
                estimated_cost_usd=0.0,
                cloud_equivalent_cost_usd=0.0,
                latency_ms=latency_ms,
                status="blocked",
                sanitized_prompt=redacted.sanitized_text,
            )
            return GatewayChatResponse(
                request_id=request_id,
                status="blocked",
                sanitized_prompt=redacted.sanitized_text,
                final_answer=(
                    "Request blocked by corporate security policy: critical PII detected "
                    "and cloud egress is prohibited under strict blocking rules."
                ),
                raw_model_answer="",
                detected_pii=redacted.entities,
                routing=routing,
                tokens_in=0,
                tokens_out=0,
                estimated_cost_usd=0.0,
                latency_ms=round(latency_ms, 2),
                rate_limit_remaining=rate_remaining,
                budget_remaining_usd=tenant.budget_remaining_usd,
            )

        # 5. LLM inference on sanitized prompt
        completion = self.llm_client.complete(
            target=routing.target,
            model_name=routing.model_name,
            sanitized_prompt=redacted.sanitized_text,
        )

        # 6. Reversible unmasking for the end user
        raw_model_answer = completion.content
        final_answer = (
            self.redactor.unmask(raw_model_answer, redacted.mapping)
            if request.unmask_response
            else raw_model_answer
        )

        latency_ms = (time.perf_counter() - started) * 1000.0
        budget_remaining = max(
            0.0,
            round(tenant.budget_remaining_usd - completion.estimated_cost_usd, 6),
        )

        # 7. Persist sanitized audit trail
        self._log_and_persist(
            request_id=request_id,
            timestamp=timestamp,
            request=request,
            routing=routing,
            pii_count=len(redacted.entities),
            pii_types=[entity.entity_type for entity in redacted.entities],
            tokens_in=completion.tokens_in,
            tokens_out=completion.tokens_out,
            estimated_cost_usd=completion.estimated_cost_usd,
            cloud_equivalent_cost_usd=completion.cloud_equivalent_cost_usd,
            latency_ms=latency_ms,
            status="completed",
            sanitized_prompt=redacted.sanitized_text,
        )

        return GatewayChatResponse(
            request_id=request_id,
            status="completed",
            sanitized_prompt=redacted.sanitized_text,
            final_answer=final_answer,
            raw_model_answer=raw_model_answer,
            detected_pii=redacted.entities,
            routing=routing,
            tokens_in=completion.tokens_in,
            tokens_out=completion.tokens_out,
            estimated_cost_usd=completion.estimated_cost_usd,
            latency_ms=round(latency_ms, 2),
            rate_limit_remaining=rate_remaining,
            budget_remaining_usd=budget_remaining,
        )

    def inspect_pii(self, text: str) -> PIIInspectResponse:
        """Inspect and redact PII without calling any LLM or modifying quotas."""
        redacted = self.redactor.redact(text)
        return PIIInspectResponse(
            sanitized_text=redacted.sanitized_text,
            detected_pii=redacted.entities,
            pii_count=len(redacted.entities),
            risk_level=compute_risk_level(redacted.entities),
        )

    def get_policies(self) -> PoliciesResponse:
        """Return active routing rules and per-team quotas."""
        return PoliciesResponse(
            block_critical_pii_to_cloud=self.settings.BLOCK_CRITICAL_PII_TO_CLOUD,
            strict_critical_pii_action=self.settings.STRICT_CRITICAL_PII_ACTION,
            short_prompt_char_threshold=self.settings.SHORT_PROMPT_CHAR_THRESHOLD,
            local_model=self.settings.LOCAL_LLM_MODEL,
            cloud_model=self.settings.CLOUD_LLM_MODEL,
            rules=self.router.describe_policies(),
            tenants=self.database.list_tenants(),
        )

    def get_audit_logs(
        self,
        *,
        team: str | None = None,
        routing_target: str | None = None,
        limit: int = 100,
    ) -> list[AuditLogEntry]:
        """Query recent sanitized audit logs."""
        return self.database.query_audit_logs(
            team=team,
            routing_target=routing_target,
            limit=limit,
        )

    def get_analytics_summary(self) -> AnalyticsSummaryResponse:
        """Return aggregated request, PII, routing, cost, and savings statistics."""
        return self.database.get_analytics_summary()

    def reset_demo_data(self) -> ResetDBResponse:
        """Clear audit logs and rate-limit events while keeping tenant policies."""
        deleted_audit, deleted_rates = self.database.reset_demo_data()
        logger.info(
            "Reset gateway demo state: deleted_audit_logs=%d deleted_rate_limit_events=%d",
            deleted_audit,
            deleted_rates,
        )
        return ResetDBResponse(
            status="reset",
            deleted_audit_logs=deleted_audit,
            deleted_rate_limit_events=deleted_rates,
        )

    def _log_and_persist(
        self,
        *,
        request_id: str,
        timestamp: str,
        request: GatewayChatRequest,
        routing: RoutingDecision,
        pii_count: int,
        pii_types: list[str],
        tokens_in: int,
        tokens_out: int,
        estimated_cost_usd: float,
        cloud_equivalent_cost_usd: float,
        latency_ms: float,
        status: str,
        sanitized_prompt: str,
    ) -> None:
        self.database.record_audit_log(
            request_id=request_id,
            timestamp=timestamp,
            user_id=request.user_id,
            team=request.team,
            policy_mode=request.policy_mode,
            routing_target=routing.target,
            model_name=routing.model_name,
            pii_count=pii_count,
            pii_types=pii_types,
            risk_level=routing.risk_level,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            estimated_cost_usd=estimated_cost_usd,
            cloud_equivalent_cost_usd=cloud_equivalent_cost_usd,
            latency_ms=latency_ms,
            status=status,
            sanitized_prompt=sanitized_prompt,
        )
        logger.info(
            "request_id=%s team=%s user_id=%s policy=%s target=%s model=%s "
            "pii_count=%d risk=%s status=%s cost_usd=%.6f latency_ms=%.2f",
            request_id,
            request.team,
            request.user_id,
            request.policy_mode,
            routing.target,
            routing.model_name,
            pii_count,
            routing.risk_level,
            status,
            estimated_cost_usd,
            latency_ms,
        )
