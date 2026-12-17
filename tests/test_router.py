"""Unit tests for PolicyRouter routing rules and risk classification."""

from __future__ import annotations

from src.config import Settings
from src.schemas import PIIEntity
from src.security.router import PolicyRouter


def _entity(entity_type: str, severity: str) -> PIIEntity:
    return PIIEntity(
        entity_type=entity_type,  # type: ignore[arg-type]
        placeholder=f"<{entity_type}_1>",
        masked_preview="***",
        start=0,
        end=5,
        severity=severity,  # type: ignore[arg-type]
    )


def test_strict_mode_routes_critical_pii_to_local() -> None:
    router = PolicyRouter(Settings(BLOCK_CRITICAL_PII_TO_CLOUD=True))
    decision = router.decide(
        sanitized_prompt="Check card <BANK_CARD_1> for customer support escalation details.",
        detected_pii=[_entity("BANK_CARD", "critical")],
        policy_mode="strict",
        prefer_local=False,
    )
    assert decision.target == "local"
    assert decision.reason == "critical_pii_routed_to_local"
    assert decision.risk_level == "critical"


def test_strict_mode_can_block_when_configured() -> None:
    router = PolicyRouter(
        Settings(BLOCK_CRITICAL_PII_TO_CLOUD=True, STRICT_CRITICAL_PII_ACTION="block")
    )
    decision = router.decide(
        sanitized_prompt="Passport <RU_PASSPORT_1> verification request for corporate compliance.",
        detected_pii=[_entity("RU_PASSPORT", "critical")],
        policy_mode="strict",
        prefer_local=False,
    )
    assert decision.target == "blocked"
    assert decision.reason == "critical_pii_blocked_from_cloud"
    assert decision.risk_level == "critical"


def test_strict_mode_routes_high_pii_local_and_medium_pii_cloud() -> None:
    router = PolicyRouter(Settings())
    long_prompt = "Please review the attached corporate inquiry and draft an appropriate summary response."

    high_decision = router.decide(
        sanitized_prompt=f"{long_prompt} <RU_INN_1>",
        detected_pii=[_entity("RU_INN", "high")],
        policy_mode="strict",
    )
    assert high_decision.target == "local"
    assert high_decision.reason == "high_risk_pii_routed_to_local"

    medium_decision = router.decide(
        sanitized_prompt=f"{long_prompt} <EMAIL_1>",
        detected_pii=[_entity("EMAIL", "medium")],
        policy_mode="strict",
    )
    assert medium_decision.target == "cloud"
    assert medium_decision.reason == "masked_medium_pii_routed_to_cloud"


def test_balanced_and_audit_only_modes() -> None:
    router = PolicyRouter(Settings())
    long_prompt = "Please summarize this billing ticket for card <BANK_CARD_1> and draft next steps."

    balanced = router.decide(
        sanitized_prompt=long_prompt,
        detected_pii=[_entity("BANK_CARD", "critical")],
        policy_mode="balanced",
    )
    assert balanced.target == "cloud"
    assert balanced.reason == "masked_pii_allowed_to_cloud"

    audit = router.decide(
        sanitized_prompt=long_prompt,
        detected_pii=[_entity("BANK_CARD", "critical")],
        policy_mode="audit_only",
    )
    assert audit.target == "cloud"
    assert audit.reason == "audit_only_cloud_passthrough"
    assert audit.risk_level == "critical"


def test_prefer_local_and_short_prompt_optimization() -> None:
    router = PolicyRouter(Settings(SHORT_PROMPT_CHAR_THRESHOLD=80))

    short_clean = router.decide(
        sanitized_prompt="What is TLS 1.3?",
        detected_pii=[],
        policy_mode="strict",
        prefer_local=False,
    )
    assert short_clean.target == "local"
    assert short_clean.reason == "short_query_cost_optimization"

    long_prefer_local = router.decide(
        sanitized_prompt="Explain how connection pooling works in FastAPI and SQLite across multiple workers in detail.",
        detected_pii=[],
        policy_mode="balanced",
        prefer_local=True,
    )
    assert long_prefer_local.target == "local"
    assert long_prefer_local.reason == "prefer_local_requested"
