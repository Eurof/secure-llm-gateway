"""FastAPI application and HTTP endpoints for Secure LLM Gateway."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Query, Request, status
from fastapi.responses import JSONResponse

from src.config import Settings, get_settings
from src.gateway.service import SecureLLMGateway
from src.llm.client import GatewayLLMClient
from src.schemas import (
    AnalyticsSummaryResponse,
    AuditLogsResponse,
    GatewayChatRequest,
    GatewayChatResponse,
    HealthResponse,
    PIIInspectRequest,
    PIIInspectResponse,
    PoliciesResponse,
    ResetDBResponse,
)
from src.security.pii import PIIRedactor
from src.security.router import PolicyRouter
from src.storage.database import GatewayDatabase

_STATUS_TO_HTTP_CODE = {
    "completed": status.HTTP_200_OK,
    "blocked": status.HTTP_403_FORBIDDEN,
    "budget_exceeded": status.HTTP_402_PAYMENT_REQUIRED,
    "rate_limited": status.HTTP_429_TOO_MANY_REQUESTS,
}


def _configure_logging(level_name: str) -> None:
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Build and configure the FastAPI application instance."""
    settings = custom_settings or get_settings()
    _configure_logging(settings.LOG_LEVEL)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        database = GatewayDatabase(settings.resolved_database_path, settings)
        database.init_db()
        gateway = SecureLLMGateway(
            settings=settings,
            database=database,
            redactor=PIIRedactor(),
            router=PolicyRouter(settings),
            llm_client=GatewayLLMClient(settings),
        )
        application.state.settings = settings
        application.state.database = database
        application.state.gateway = gateway
        yield

    application = FastAPI(
        title="Secure LLM Gateway",
        description="Enterprise AI security proxy with bilingual PII redaction, policy routing, and SQLite audit logging.",
        version="1.0.0",
        lifespan=lifespan,
    )

    def _get_gateway(req: Request) -> SecureLLMGateway:
        return req.app.state.gateway

    @application.get("/health", response_model=HealthResponse, tags=["System"])
    def health(req: Request) -> HealthResponse:
        cfg: Settings = req.app.state.settings
        return HealthResponse(
            status="ok",
            database=str(cfg.resolved_database_path.name),
            llm_mode=cfg.LLM_MODE,
            local_model=cfg.LOCAL_LLM_MODEL,
            cloud_model=cfg.CLOUD_LLM_MODEL,
        )

    @application.get("/policies", response_model=PoliciesResponse, tags=["Governance"])
    def policies(req: Request) -> PoliciesResponse:
        return _get_gateway(req).get_policies()

    @application.post(
        "/v1/gateway/chat",
        response_model=GatewayChatResponse,
        responses={
            402: {"model": GatewayChatResponse, "description": "Daily team budget exceeded"},
            403: {"model": GatewayChatResponse, "description": "Blocked by security policy"},
            429: {"model": GatewayChatResponse, "description": "Per-minute rate limit exceeded"},
        },
        tags=["Gateway"],
    )
    def gateway_chat(payload: GatewayChatRequest, req: Request) -> GatewayChatResponse | JSONResponse:
        result = _get_gateway(req).handle_chat(payload)
        http_code = _STATUS_TO_HTTP_CODE.get(result.status, status.HTTP_200_OK)
        if http_code != status.HTTP_200_OK:
            return JSONResponse(status_code=http_code, content=result.model_dump(mode="json"))
        return result

    @application.post("/v1/pii/inspect", response_model=PIIInspectResponse, tags=["Security"])
    def inspect_pii(payload: PIIInspectRequest, req: Request) -> PIIInspectResponse:
        return _get_gateway(req).inspect_pii(payload.text)

    @application.get("/v1/audit/logs", response_model=AuditLogsResponse, tags=["Audit"])
    def audit_logs(
        req: Request,
        team: str | None = Query(default=None),
        routing_target: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> AuditLogsResponse:
        logs = _get_gateway(req).get_audit_logs(
            team=team,
            routing_target=routing_target,
            limit=limit,
        )
        return AuditLogsResponse(total=len(logs), logs=logs)

    @application.get("/v1/analytics/summary", response_model=AnalyticsSummaryResponse, tags=["Audit"])
    def analytics_summary(req: Request) -> AnalyticsSummaryResponse:
        return _get_gateway(req).get_analytics_summary()

    @application.post("/v1/db/reset", response_model=ResetDBResponse, tags=["System"])
    def reset_db(req: Request) -> ResetDBResponse:
        return _get_gateway(req).reset_demo_data()

    return application


app = create_app()
