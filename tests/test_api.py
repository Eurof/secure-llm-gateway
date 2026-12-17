"""API endpoint tests and Streamlit UI smoke test."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import streamlit as st
from fastapi.testclient import TestClient
from src.api.main import create_app
from src.config import Settings
from streamlit.testing.v1 import AppTest


def _make_test_settings(tmp_path: Path, **overrides: object) -> Settings:
    params: dict[str, object] = {
        "DATABASE_PATH": str(tmp_path / "api_test.db"),
        "LLM_MODE": "mock",
        "DEFAULT_RATE_LIMIT_PER_MIN": 20,
        "DEFAULT_DAILY_BUDGET_USD": 5.0,
    }
    params.update(overrides)
    return Settings(**params)  # type: ignore[arg-type]


def test_health_and_policies_endpoints(tmp_path: Path) -> None:
    app = create_app(_make_test_settings(tmp_path))
    with TestClient(app) as client:
        health_resp = client.get("/health")
        assert health_resp.status_code == 200
        health_data = health_resp.json()
        assert health_data["status"] == "ok"
        assert health_data["llm_mode"] == "mock"

        policies_resp = client.get("/policies")
        assert policies_resp.status_code == 200
        policies_data = policies_resp.json()
        assert policies_data["block_critical_pii_to_cloud"] is True
        teams = {t["team"] for t in policies_data["tenants"]}
        assert {"support", "engineering", "sales", "finance"} <= teams


def test_pii_inspect_endpoint(tmp_path: Path) -> None:
    app = create_app(_make_test_settings(tmp_path))
    with TestClient(app) as client:
        resp = client.post(
            "/v1/pii/inspect",
            json={"text": "Сотрудник Анна Петрова, тел. +7 (999) 111-22-33, ИНН 7707083893."},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["pii_count"] == 3
        assert data["risk_level"] == "high"
        assert "7707083893" not in data["sanitized_text"]
        assert "+7 (999) 111-22-33" not in data["sanitized_text"]


def test_chat_audit_analytics_and_reset_flow(tmp_path: Path) -> None:
    app = create_app(_make_test_settings(tmp_path))
    with TestClient(app) as client:
        # 1. Russian critical PII request -> local
        r1 = client.post(
            "/v1/gateway/chat",
            json={
                "user_id": "sup_01",
                "team": "support",
                "prompt": "Клиент Иванов Иван, паспорт 4512 893412, телефон +7 (999) 123-45-67. Проверь заявку.",
                "policy_mode": "strict",
                "unmask_response": True,
            },
        )
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["status"] == "completed"
        assert d1["routing"]["target"] == "local"
        assert "4512 893412" not in d1["sanitized_prompt"]

        # 2. Clean long sales request -> cloud
        r2 = client.post(
            "/v1/gateway/chat",
            json={
                "user_id": "sales_01",
                "team": "sales",
                "prompt": "Draft a detailed follow-up email to partner@enterprise.io regarding annual contract renewal pricing.",
                "policy_mode": "balanced",
                "unmask_response": True,
            },
        )
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["status"] == "completed"
        assert d2["routing"]["target"] == "cloud"
        assert d2["estimated_cost_usd"] > 0

        # 3. Filtered audit logs
        logs_local = client.get("/v1/audit/logs", params={"routing_target": "local"}).json()
        assert logs_local["total"] == 1
        assert logs_local["logs"][0]["team"] == "support"

        logs_sales = client.get("/v1/audit/logs", params={"team": "sales"}).json()
        assert logs_sales["total"] == 1
        assert "partner@enterprise.io" not in logs_sales["logs"][0]["sanitized_prompt"]

        # 4. Analytics summary
        summary = client.get("/v1/analytics/summary").json()
        assert summary["total_requests"] == 2
        assert summary["local_requests"] == 1
        assert summary["cloud_requests"] == 1
        assert summary["pii_entities_redacted"] >= 4
        assert summary["estimated_cloud_savings_usd"] > 0

        # 5. Reset demo logs
        reset = client.post("/v1/db/reset")
        assert reset.status_code == 200
        assert reset.json()["deleted_audit_logs"] == 2

        summary_after = client.get("/v1/analytics/summary").json()
        assert summary_after["total_requests"] == 0


def test_api_returns_429_and_403_with_gateway_schema(tmp_path: Path) -> None:
    app = create_app(
        _make_test_settings(
            tmp_path,
            DEFAULT_RATE_LIMIT_PER_MIN=1,
            STRICT_CRITICAL_PII_ACTION="block",
        )
    )
    with TestClient(app) as client:
        # 1st call hits strict critical PII block -> 403
        blocked = client.post(
            "/v1/gateway/chat",
            json={
                "user_id": "u_block",
                "team": "support",
                "prompt": "Check Visa card 4276 1234 5678 9014 for billing reversal details.",
                "policy_mode": "strict",
                "prefer_local": False,
            },
        )
        assert blocked.status_code == 403
        assert blocked.json()["status"] == "blocked"

        # 2nd call from same user hits rate limit -> 429
        limited = client.post(
            "/v1/gateway/chat",
            json={
                "user_id": "u_block",
                "team": "support",
                "prompt": "Hello!",
                "policy_mode": "strict",
            },
        )
        assert limited.status_code == 429
        assert limited.json()["status"] == "rate_limited"


def test_streamlit_ui_renders_cleanly_with_mocked_backend(tmp_path: Path) -> None:
    app = create_app(_make_test_settings(tmp_path))
    with TestClient(app) as api_client:

        class ClientProxy:
            def get(self, url: str, params: dict | None = None):  # type: ignore[no-untyped-def]
                path = "/" + url.split("://", 1)[1].split("/", 1)[1]
                return api_client.get(path, params=params)

            def post(self, url: str, json: dict | None = None):  # type: ignore[no-untyped-def]
                path = "/" + url.split("://", 1)[1].split("/", 1)[1]
                return api_client.post(path, json=json)

        proxy = ClientProxy()
        ui_path = Path(__file__).resolve().parent.parent / "ui" / "app.py"
        st.cache_resource.clear()
        with patch("httpx.Client", return_value=proxy):
            at = AppTest.from_file(ui_path, default_timeout=15).run()
            assert not at.exception
            at.button(key="send_gateway_btn").click().run()
            assert not at.exception
            assert len(at.metric) >= 4
        st.cache_resource.clear()
