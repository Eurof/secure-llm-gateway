"""Integration tests for SecureLLMGateway quotas, unmasking, and zero raw PII in SQLite."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.config import Settings
from src.gateway.service import SecureLLMGateway
from src.schemas import GatewayChatRequest
from src.storage.database import GatewayDatabase


def _make_gateway(tmp_path: Path, **setting_overrides: object) -> tuple[SecureLLMGateway, GatewayDatabase, Path]:
    db_path = tmp_path / "gateway_test.db"
    defaults: dict[str, object] = {
        "DATABASE_PATH": str(db_path),
        "LLM_MODE": "mock",
        "DEFAULT_RATE_LIMIT_PER_MIN": 20,
        "DEFAULT_DAILY_BUDGET_USD": 5.0,
    }
    defaults.update(setting_overrides)
    settings = Settings(**defaults)  # type: ignore[arg-type]
    db = GatewayDatabase(db_path, settings)
    db.init_db()
    gateway = SecureLLMGateway(settings=settings, database=db)
    return gateway, db, db_path


def test_gateway_unmasking_and_zero_raw_pii_in_sqlite(tmp_path: Path) -> None:
    gateway, _, db_path = _make_gateway(tmp_path)
    raw_name = "Иванов Иван Иванович"
    raw_passport = "4512 893412"
    raw_phone = "+7 (999) 123-45-67"

    req = GatewayChatRequest(
        user_id="op_01",
        team="support",
        prompt=(
            f"Клиент {raw_name}, паспорт {raw_passport}, телефон {raw_phone}. "
            "Подготовь ответ по проверке статуса."
        ),
        unmask_response=True,
        policy_mode="strict",
    )
    resp = gateway.handle_chat(req)

    assert resp.status == "completed"
    assert resp.routing.target == "local"
    assert resp.estimated_cost_usd == 0.0
    assert raw_name not in resp.sanitized_prompt
    assert raw_passport not in resp.sanitized_prompt
    assert raw_phone not in resp.sanitized_prompt

    # Raw model answer preserves placeholders; final answer restores them
    assert "<FULL_NAME_1>" in resp.raw_model_answer
    assert raw_name in resp.final_answer
    assert raw_phone in resp.final_answer

    # Inspect raw SQLite rows to guarantee zero raw PII persistence
    with closing(sqlite3.connect(db_path)) as conn:
        rows = conn.execute("SELECT sanitized_prompt, pii_types FROM audit_logs").fetchall()
    assert len(rows) == 1
    serialized = " ".join(str(cell) for row in rows for cell in row)
    assert raw_name not in serialized
    assert raw_passport not in serialized
    assert raw_phone not in serialized


def test_gateway_unmask_disabled_keeps_placeholders(tmp_path: Path) -> None:
    gateway, _, _ = _make_gateway(tmp_path)
    req = GatewayChatRequest(
        user_id="sales_01",
        team="sales",
        prompt="Draft a polite outreach note to partner@acme.com for contact Sarah Connor regarding renewal.",
        unmask_response=False,
        policy_mode="balanced",
    )
    resp = gateway.handle_chat(req)

    assert resp.status == "completed"
    assert resp.routing.target == "cloud"
    assert "sarah.connor" not in resp.final_answer.lower()
    assert "partner@acme.com" not in resp.final_answer
    assert "<EMAIL_1>" in resp.final_answer


def test_rate_limiting_and_sliding_window_reset(tmp_path: Path) -> None:
    gateway, db, _ = _make_gateway(tmp_path, DEFAULT_RATE_LIMIT_PER_MIN=2)
    db.upsert_tenant("support", daily_budget_usd=5.0, rate_limit_per_min=2)

    prompt = "Explain best practices for secure token handling in enterprise Python APIs."
    r1 = gateway.handle_chat(GatewayChatRequest(user_id="u1", team="support", prompt=prompt))
    r2 = gateway.handle_chat(GatewayChatRequest(user_id="u1", team="support", prompt=prompt))
    r3 = gateway.handle_chat(GatewayChatRequest(user_id="u1", team="support", prompt=prompt))

    assert r1.status == "completed"
    assert r1.rate_limit_remaining == 1
    assert r2.status == "completed"
    assert r2.rate_limit_remaining == 0
    assert r3.status == "rate_limited"
    assert r3.routing.target == "blocked"
    assert r3.rate_limit_remaining == 0

    # After 61 seconds, sliding window allows requests again
    allowed_later, rem_later = db.check_and_consume_rate_limit("u1", "support", now_ts=9999999999.0)
    assert allowed_later is True
    assert rem_later == 1


def test_daily_budget_enforcement(tmp_path: Path) -> None:
    gateway, db, _ = _make_gateway(tmp_path)
    db.upsert_tenant("sales", daily_budget_usd=0.0001, rate_limit_per_min=20)

    long_prompt = (
        "Draft a detailed enterprise renewal proposal covering multi-year licensing discounts, "
        "SLA guarantees, onboarding milestones, and dedicated support escalation channels."
    )
    first = gateway.handle_chat(
        GatewayChatRequest(user_id="s1", team="sales", prompt=long_prompt, policy_mode="balanced")
    )
    assert first.status == "completed"
    assert first.routing.target == "cloud"
    assert first.estimated_cost_usd > 0.0001
    assert first.budget_remaining_usd == 0.0

    second = gateway.handle_chat(
        GatewayChatRequest(user_id="s1", team="sales", prompt=long_prompt, policy_mode="balanced")
    )
    assert second.status == "budget_exceeded"
    assert second.routing.target == "blocked"
    assert second.budget_remaining_usd == 0.0


def test_live_openai_client_receives_only_sanitized_prompt(tmp_path: Path) -> None:
    gateway, _, _ = _make_gateway(
        tmp_path,
        LLM_MODE="live",
        CLOUD_LLM_API_KEY="test-key",
    )
    captured_messages: list[list[dict[str, str]]] = []

    class FakeCompletions:
        def create(self, **kwargs: object) -> object:
            captured_messages.append(kwargs["messages"])  # type: ignore[arg-type]
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(content="Follow up with <FULL_NAME_1> at <EMAIL_1>.")
                    )
                ],
                usage=SimpleNamespace(prompt_tokens=40, completion_tokens=15),
            )

    fake_client = SimpleNamespace(chat=SimpleNamespace(completions=FakeCompletions()))

    with patch("src.llm.client.OpenAI", return_value=fake_client):
        resp = gateway.handle_chat(
            GatewayChatRequest(
                user_id="s2",
                team="sales",
                prompt="Write a contract update email to client@acme.com for customer John Doe.",
                policy_mode="balanced",
                unmask_response=True,
            )
        )

    assert resp.status == "completed"
    assert len(captured_messages) == 1
    sent_user_prompt = captured_messages[0][1]["content"]
    assert "John Doe" not in sent_user_prompt
    assert "client@acme.com" not in sent_user_prompt
    assert "<FULL_NAME_1>" in sent_user_prompt
    assert "<EMAIL_1>" in sent_user_prompt
    assert "John Doe" in resp.final_answer
    assert "client@acme.com" in resp.final_answer
