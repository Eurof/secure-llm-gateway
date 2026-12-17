"""Interactive Streamlit dashboard for Secure LLM Gateway."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import httpx
import pandas as pd
import plotly.express as px
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
API_BASE_URL = os.environ.get("API_BASE_URL", "http://localhost:8000").rstrip("/")
EVAL_RESULTS_PATH = PROJECT_ROOT / "eval" / "results.md"

DEMO_SCENARIOS: dict[str, dict[str, Any]] = {
    "ru_passport_phone": {
        "label": "RU passport & phone",
        "team": "support",
        "policy_mode": "strict",
        "prefer_local": False,
        "prompt": (
            "Клиент Иванов Иван Иванович обратился по смене номера. "
            "Паспорт 4512 893412, телефон +7 (999) 123-45-67. "
            "Подготовь краткую памятку для оператора."
        ),
    },
    "bank_card": {
        "label": "Bank card (Luhn)",
        "team": "finance",
        "policy_mode": "strict",
        "prefer_local": False,
        "prompt": (
            "Customer Sarah Connor requested a refund check for Visa card "
            "4276 1234 5678 9014. Draft a confirmation note to sarah.connor@acme.com."
        ),
    },
    "safe_code": {
        "label": "Safe engineering query",
        "team": "engineering",
        "policy_mode": "strict",
        "prefer_local": False,
        "prompt": (
            "Explain best practices for parameterized SQLite queries, Pydantic v2 validation, "
            "and structured audit logging in a FastAPI microservice."
        ),
    },
    "sales_email": {
        "label": "Sales outreach (email)",
        "team": "sales",
        "policy_mode": "balanced",
        "prefer_local": False,
        "prompt": (
            "Draft a polite follow-up proposal email to partner@enterprise.io for contact "
            "Michael Brown regarding Q4 licensing and call back +1 (415) 555-0199."
        ),
    },
}


@st.cache_resource
def get_http_client() -> httpx.Client:
    """Create a shared HTTP client for gateway API calls."""
    return httpx.Client(timeout=15.0)


def api_get(path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    """Perform a GET request against the gateway API."""
    client = get_http_client()
    response = client.get(f"{API_BASE_URL}{path}", params=params)
    response.raise_for_status()
    return response.json()


def api_post(path: str, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    """Perform a POST request and return HTTP status alongside parsed JSON."""
    client = get_http_client()
    response = client.post(f"{API_BASE_URL}{path}", json=payload)
    if response.status_code >= 500:
        response.raise_for_status()
    return response.status_code, response.json()


def load_benchmark_report(path: Path) -> tuple[dict[str, str], pd.DataFrame, str]:
    """Parse aggregate metrics and scenario table from eval/results.md."""
    if not path.exists():
        return {}, pd.DataFrame(), ""

    raw_markdown = path.read_text(encoding="utf-8")
    metrics: dict[str, str] = {}
    scenario_rows: list[dict[str, str]] = []

    in_metrics = False
    in_scenarios = False
    for line in raw_markdown.splitlines():
        stripped = line.strip()
        if stripped.startswith("## Aggregate Metrics"):
            in_metrics = True
            in_scenarios = False
            continue
        if stripped.startswith("## Scenario Breakdown"):
            in_metrics = False
            in_scenarios = True
            continue
        if not stripped.startswith("|") or ":---" in stripped:
            continue

        cells = [cell.strip().strip("`").replace("**", "") for cell in stripped.strip("|").split("|")]
        if in_metrics and len(cells) >= 2 and cells[0] != "Metric":
            metrics[cells[0]] = cells[1]
        elif in_scenarios and len(cells) >= 8 and cells[0] != "Case ID":
            scenario_rows.append(
                {
                    "Case ID": cells[0],
                    "Lang": cells[1],
                    "Policy": cells[2],
                    "Expected PII": cells[3],
                    "Detected PII": cells[4],
                    "TP / FP / FN": cells[5],
                    "Route": cells[6],
                    "Zero Raw Leak": cells[7],
                }
            )

    return metrics, pd.DataFrame(scenario_rows), raw_markdown


def apply_demo_scenario(scenario_key: str) -> None:
    """Populate proxy form controls from a predefined demonstration scenario."""
    preset = DEMO_SCENARIOS[scenario_key]
    st.session_state["proxy_team"] = preset["team"]
    st.session_state["proxy_policy_mode"] = preset["policy_mode"]
    st.session_state["proxy_prefer_local"] = preset["prefer_local"]
    st.session_state["proxy_prompt"] = preset["prompt"]


def init_session_state() -> None:
    """Initialize Streamlit session state keys once."""
    st.session_state.setdefault("proxy_team", "support")
    st.session_state.setdefault("proxy_user_id", "alice.ivanova")
    st.session_state.setdefault("proxy_policy_mode", "strict")
    st.session_state.setdefault("proxy_prefer_local", False)
    st.session_state.setdefault("proxy_unmask_response", True)
    st.session_state.setdefault("proxy_prompt", DEMO_SCENARIOS["ru_passport_phone"]["prompt"])
    st.session_state.setdefault("last_chat_status", None)
    st.session_state.setdefault("last_chat_response", None)


st.set_page_config(
    page_title="Secure LLM Gateway",
    page_icon=":material/shield_lock:",
    layout="wide",
)

init_session_state()

# Header and live gateway health status
with st.container(horizontal=True, vertical_alignment="center"):
    with st.container(gap=None):
        st.title("Secure LLM gateway", icon=":material/shield_lock:", anchor=False)
        st.caption(
            "Enterprise AI security proxy for bilingual PII redaction, policy routing, "
            "quota control, and SQLite audit logging."
        )
    with st.container(horizontal=True, horizontal_alignment="right", width="content"):
        try:
            health = api_get("/health")
            st.badge(
                f"Gateway online ({health.get('llm_mode', 'auto')})",
                icon=":material/check_circle:",
                color="green",
            )
        except httpx.HTTPError:
            st.badge(
                "Gateway offline",
                icon=":material/error:",
                color="red",
            )

with st.sidebar:
    st.subheader("Gateway connection", icon=":material/settings_ethernet:")
    st.text_input(
        "Gateway API URL",
        value=API_BASE_URL,
        disabled=True,
        help="Configured via API_BASE_URL environment variable.",
    )
    st.caption("Runtime telemetry and policies are fetched directly from the FastAPI service.")
    st.divider()
    st.markdown("**Protected PII classes**")
    st.markdown(
        "- `BANK_CARD` (critical, Luhn check)\n"
        "- `RU_PASSPORT` (critical)\n"
        "- `RU_SNILS` (critical, checksum)\n"
        "- `RU_INN` (high, 10/12 digits)\n"
        "- `EMAIL` (medium)\n"
        "- `PHONE` (medium, RU & intl)\n"
        "- `FULL_NAME` (medium, RU & EN)"
    )

tab_proxy, tab_audit, tab_policies = st.tabs(
    [
        ":material/security: Secure chat proxy",
        ":material/analytics: Audit log & analytics",
        ":material/policy: Security benchmark & policies",
    ],
    key="main_tabs",
    on_change="rerun",
)

if tab_proxy.open:
    with tab_proxy:
        st.subheader("Quick demonstration scenarios", icon=":material/bolt:")
        with st.container(horizontal=True):
            for key, scenario in DEMO_SCENARIOS.items():
                st.button(
                    scenario["label"],
                    key=f"demo_btn_{key}",
                    icon=":material/play_arrow:",
                    on_click=apply_demo_scenario,
                    args=(key,),
                )

        st.space("small")

        with st.container(border=True):
            ctrl_col1, ctrl_col2, ctrl_col3 = st.columns([1, 1, 1.4], vertical_alignment="bottom")
            with ctrl_col1:
                team = st.selectbox(
                    "Team",
                    options=["support", "engineering", "sales", "finance"],
                    key="proxy_team",
                )
            with ctrl_col2:
                user_id = st.text_input(
                    "User ID",
                    key="proxy_user_id",
                    placeholder="e.g. alice.ivanova",
                )
            with ctrl_col3:
                policy_mode = st.segmented_control(
                    "Policy mode",
                    options=["strict", "balanced", "audit_only"],
                    required=True,
                    key="proxy_policy_mode",
                )

            opt_col1, opt_col2 = st.columns(2)
            with opt_col1:
                prefer_local = st.checkbox(
                    "Prefer local model (save cloud budget)",
                    key="proxy_prefer_local",
                )
            with opt_col2:
                unmask_response = st.checkbox(
                    "Unmask placeholders in final answer",
                    key="proxy_unmask_response",
                )

            prompt_text = st.text_area(
                "Employee prompt",
                key="proxy_prompt",
                height=120,
                placeholder="Enter a Russian or English prompt containing corporate context or PII...",
            )

            with st.container(horizontal=True, horizontal_alignment="right"):
                send_clicked = st.button(
                    "Send through secure gateway",
                    type="primary",
                    icon=":material/send:",
                    key="send_gateway_btn",
                )

        if send_clicked:
            if not user_id.strip() or not prompt_text.strip():
                st.warning(
                    "Provide both a non-empty User ID and prompt before sending.",
                    title="Missing required fields",
                    icon=":material/warning:",
                )
            else:
                try:
                    status_code, data = api_post(
                        "/v1/gateway/chat",
                        {
                            "user_id": user_id.strip(),
                            "team": team,
                            "prompt": prompt_text,
                            "prefer_local": prefer_local,
                            "unmask_response": unmask_response,
                            "policy_mode": policy_mode,
                        },
                    )
                    st.session_state["last_chat_status"] = status_code
                    st.session_state["last_chat_response"] = data
                except httpx.HTTPError as exc:
                    st.error(
                        f"Failed to reach Secure LLM Gateway at {API_BASE_URL}: {exc}",
                        title="Gateway connection error",
                        icon=":material/error:",
                    )

        response_data: dict[str, Any] | None = st.session_state.get("last_chat_response")
        if response_data:
            req_status = response_data.get("status", "completed")
            routing = response_data.get("routing", {})
            target = routing.get("target", "unknown")

            if req_status == "completed":
                st.success(
                    f"Request `{response_data.get('request_id')}` processed via **{target}** "
                    f"model `{routing.get('model_name')}` (reason: `{routing.get('reason')}`).",
                    title="Request completed safely",
                    icon=":material/verified_user:",
                )
            else:
                st.error(
                    f"Request `{response_data.get('request_id')}` stopped with status "
                    f"`{req_status}` (reason: `{routing.get('reason')}`).",
                    title="Policy or quota enforcement triggered",
                    icon=":material/gpp_maybe:",
                )

            # Telemetry cards
            m1, m2, m3, m4 = st.columns(4)
            m1.metric(
                "Route & risk",
                f"{target.upper()} ({routing.get('risk_level', 'none')})",
                delta=routing.get("model_name", "none"),
                delta_color="off",
                delta_arrow="off",
                border=True,
                height="stretch",
            )
            m2.metric(
                "Tokens (in / out)",
                f"{response_data.get('tokens_in', 0)} / {response_data.get('tokens_out', 0)}",
                delta=f"{response_data.get('latency_ms', 0.0):.1f} ms",
                delta_color="off",
                delta_arrow="off",
                border=True,
                height="stretch",
            )
            m3.metric(
                "Estimated cost",
                f"${response_data.get('estimated_cost_usd', 0.0):.6f}",
                delta=f"${response_data.get('budget_remaining_usd', 0.0):.4f} left",
                delta_color="off",
                delta_arrow="off",
                border=True,
                height="stretch",
            )
            m4.metric(
                "Rate limit remaining",
                f"{response_data.get('rate_limit_remaining', 0)} req/min",
                delta=f"{len(response_data.get('detected_pii', []))} PII masked",
                delta_color="off",
                delta_arrow="off",
                border=True,
                height="stretch",
            )

            st.space("small")

            # Side-by-side comparison: Sanitized Prompt vs Unmasked Response
            comp_left, comp_right = st.columns(2)
            with comp_left, st.container(border=True, height="stretch"):
                st.markdown("**:material/visibility_off: What reached the model (sanitized prompt)**")
                st.caption("Raw PII is stripped and replaced with reversible placeholders before inference.")
                st.code(response_data.get("sanitized_prompt", ""), language=None)

            with comp_right, st.container(border=True, height="stretch"):
                st.markdown("**:material/visibility: What the user saw (unmasked response)**")
                st.caption("Original values are restored locally only if unmasking is enabled.")
                st.markdown(response_data.get("final_answer", ""))
                raw_answer = response_data.get("raw_model_answer", "")
                if raw_answer:
                    raw_exp = st.expander("Inspect raw model output (before unmasking)")
                    with raw_exp:
                        st.code(raw_answer, language=None)

            # Detected PII breakdown table
            detected = response_data.get("detected_pii", [])
            with st.container(border=True):
                st.markdown("**:material/fingerprint: Detected PII entities**")
                if detected:
                    pii_df = pd.DataFrame(detected)
                    st.dataframe(
                        pii_df,
                        hide_index=True,
                        alt="Table of PII entities detected and masked in the prompt",
                        column_config={
                            "entity_type": st.column_config.TextColumn("Entity type"),
                            "placeholder": st.column_config.TextColumn("Placeholder"),
                            "masked_preview": st.column_config.TextColumn("Masked preview"),
                            "severity": st.column_config.TextColumn("Severity"),
                            "start": st.column_config.NumberColumn("Start", format="%d"),
                            "end": st.column_config.NumberColumn("End", format="%d"),
                        },
                    )
                else:
                    st.info(
                        "No personal or regulated entities were detected in this prompt.",
                        icon=":material/check:",
                    )

if tab_audit.open:
    with tab_audit:
        with st.container(horizontal=True, vertical_alignment="center"):
            st.subheader("Audit telemetry & cost savings", icon=":material/monitoring:")
            with st.container(horizontal=True, horizontal_alignment="right", width="content"):
                if st.button("Refresh", icon=":material/refresh:", key="refresh_audit_btn"):
                    st.rerun()
                if st.button(
                    "Reset demo logs",
                    icon=":material/delete_sweep:",
                    type="secondary",
                    key="reset_logs_btn",
                ):
                    try:
                        _, reset_info = api_post("/v1/db/reset")
                        st.toast(
                            f"Cleared {reset_info.get('deleted_audit_logs', 0)} audit logs.",
                            icon=":material/check:",
                        )
                        st.rerun()
                    except httpx.HTTPError as exc:
                        st.error(f"Failed to reset demo logs: {exc}", title="Reset failed")

        try:
            summary = api_get("/v1/analytics/summary")
            logs_payload = api_get("/v1/audit/logs", params={"limit": 100})
        except httpx.HTTPError as exc:
            st.error(
                f"Unable to fetch audit analytics from {API_BASE_URL}: {exc}",
                title="Analytics unavailable",
                icon=":material/error:",
            )
            summary = None
            logs_payload = None

        if summary is not None and logs_payload is not None:
            k1, k2, k3, k4 = st.columns(4)
            k1.metric(
                "Total requests",
                f"{summary['total_requests']}",
                border=True,
                height="stretch",
            )
            k2.metric(
                "PII entities redacted",
                f"{summary['pii_entities_redacted']}",
                border=True,
                height="stretch",
            )
            k3.metric(
                "Cost saved vs cloud",
                f"${summary['estimated_cloud_savings_usd']:.4f}",
                border=True,
                height="stretch",
            )
            k4.metric(
                "Blocked requests",
                f"{summary['blocked_requests']}",
                border=True,
                height="stretch",
            )

            st.space("small")

            chart_c1, chart_c2, chart_c3 = st.columns(3)
            with chart_c1, st.container(border=True, height="stretch"):
                st.markdown("**Local vs cloud routing**")
                routing_df = pd.DataFrame(
                    {
                        "Route": ["Local LLM", "Cloud LLM", "Blocked"],
                        "Requests": [
                            summary["local_requests"],
                            summary["cloud_requests"],
                            summary["blocked_requests"],
                        ],
                    }
                )
                if routing_df["Requests"].sum() > 0:
                    fig_route = px.pie(
                        routing_df,
                        names="Route",
                        values="Requests",
                        hole=0.5,
                        color="Route",
                        color_discrete_map={
                            "Local LLM": "#059669",
                            "Cloud LLM": "#1D4ED8",
                            "Blocked": "#DC2626",
                        },
                    )
                    fig_route.update_layout(
                        margin=dict(t=16, b=16, l=8, r=8),
                        height=300,
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="rgba(0,0,0,0)",
                    )
                    st.plotly_chart(
                        fig_route,
                        alt="Distribution of gateway requests across local, cloud, and blocked routes",
                    )
                else:
                    st.caption("Send requests in the Secure chat proxy tab to populate routing data.")

            with chart_c2, st.container(border=True, height="stretch"):
                st.markdown("**PII types breakdown**")
                pii_map: dict[str, int] = summary.get("pii_by_type", {})
                if pii_map:
                    pii_counts_df = pd.DataFrame(
                        [{"Entity type": k, "Count": v} for k, v in sorted(pii_map.items())]
                    )
                    fig_pii = px.bar(
                        pii_counts_df,
                        x="Entity type",
                        y="Count",
                        color="Entity type",
                    )
                    fig_pii.update_layout(
                        showlegend=False,
                        margin=dict(t=16, b=16, l=8, r=8),
                        height=300,
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="rgba(0,0,0,0)",
                    )
                    st.plotly_chart(
                        fig_pii,
                        alt="Count of redacted PII entities grouped by entity type",
                    )
                else:
                    st.caption("No PII redactions recorded yet.")

            with chart_c3, st.container(border=True, height="stretch"):
                st.markdown("**Spend by team (USD)**")
                team_rows = summary.get("by_team", [])
                if team_rows:
                    team_df = pd.DataFrame(team_rows)
                    fig_team = px.bar(
                        team_df,
                        x="team",
                        y="total_cost_usd",
                        color="team",
                        labels={"team": "Team", "total_cost_usd": "Spend (USD)"},
                    )
                    fig_team.update_layout(
                        showlegend=False,
                        margin=dict(t=16, b=16, l=8, r=8),
                        height=300,
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="rgba(0,0,0,0)",
                    )
                    st.plotly_chart(
                        fig_team,
                        alt="Estimated LLM API spend in USD grouped by corporate team",
                    )
                else:
                    st.caption("No team spending recorded yet.")

            with st.container(border=True):
                st.markdown("**Recent sanitized audit logs**")
                filter_col1, filter_col2 = st.columns(2)
                with filter_col1:
                    team_filter = st.selectbox(
                        "Filter by team",
                        options=["all", "support", "engineering", "sales", "finance"],
                        key="audit_team_filter",
                    )
                with filter_col2:
                    route_filter = st.selectbox(
                        "Filter by routing target",
                        options=["all", "local", "cloud", "blocked"],
                        key="audit_route_filter",
                    )

                logs_list = logs_payload.get("logs", [])
                if logs_list:
                    logs_df = pd.DataFrame(logs_list)
                    if team_filter != "all":
                        logs_df = logs_df[logs_df["team"] == team_filter]
                    if route_filter != "all":
                        logs_df = logs_df[logs_df["routing_target"] == route_filter]

                    display_cols = [
                        "timestamp",
                        "request_id",
                        "team",
                        "user_id",
                        "policy_mode",
                        "routing_target",
                        "model_name",
                        "pii_count",
                        "pii_types",
                        "risk_level",
                        "estimated_cost_usd",
                        "status",
                        "sanitized_prompt",
                    ]
                    logs_df = logs_df[[col for col in display_cols if col in logs_df.columns]]
                    st.dataframe(
                        logs_df,
                        hide_index=True,
                        alt="Recent sanitized gateway audit logs with routing, PII count, and cost",
                        column_config={
                            "pii_types": st.column_config.ListColumn("PII types"),
                            "estimated_cost_usd": st.column_config.NumberColumn(
                                "Cost (USD)", format="$%.6f"
                            ),
                        },
                    )
                else:
                    st.info("Audit log is currently empty.", icon=":material/info:")

if tab_policies.open:
    with tab_policies:
        st.subheader("Governance policies & tenant limits", icon=":material/policy:")
        try:
            policies_data = api_get("/policies")
        except httpx.HTTPError as exc:
            st.error(
                f"Unable to fetch policies from {API_BASE_URL}: {exc}",
                title="Policies unavailable",
                icon=":material/error:",
            )
            policies_data = None

        if policies_data is not None:
            pol_left, pol_right = st.columns(2)
            with pol_left, st.container(border=True, height="stretch"):
                st.markdown("**Routing policy modes**")
                rules_df = pd.DataFrame(policies_data.get("rules", []))
                st.dataframe(
                    rules_df,
                    hide_index=True,
                    alt="Comparison of strict, balanced, and audit_only routing policy modes",
                )

            with pol_right, st.container(border=True, height="stretch"):
                st.markdown("**Team quotas & daily budgets**")
                tenants_df = pd.DataFrame(policies_data.get("tenants", []))
                st.dataframe(
                    tenants_df,
                    hide_index=True,
                    alt="Per-team daily USD budgets, per-minute rate limits, and remaining budget",
                    column_config={
                        "daily_budget_usd": st.column_config.NumberColumn(
                            "Daily budget", format="$%.2f"
                        ),
                        "spent_today_usd": st.column_config.NumberColumn(
                            "Spent today", format="$%.4f"
                        ),
                        "budget_remaining_usd": st.column_config.NumberColumn(
                            "Remaining", format="$%.4f"
                        ),
                    },
                )

        st.space("small")
        st.subheader("Security benchmark results", icon=":material/fact_check:")
        metrics_map, scenarios_df, raw_report = load_benchmark_report(EVAL_RESULTS_PATH)
        if metrics_map:
            b1, b2, b3, b4 = st.columns(4)
            b1.metric("PII recall", metrics_map.get("PII Recall", "N/A"), border=True, height="stretch")
            b2.metric(
                "PII precision",
                metrics_map.get("PII Precision", "N/A"),
                border=True,
                height="stretch",
            )
            b3.metric(
                "Zero raw PII leak rate",
                metrics_map.get("Zero Raw PII Leak Rate", "N/A"),
                border=True,
                height="stretch",
            )
            b4.metric(
                "Policy compliance",
                metrics_map.get("Routing Policy Compliance", "N/A"),
                border=True,
                height="stretch",
            )

            if not scenarios_df.empty:
                st.dataframe(
                    scenarios_df,
                    hide_index=True,
                    alt="Scenario-by-scenario security benchmark evaluation results across 16 EN and RU prompts",
                )

            report_exp = st.expander("View raw eval/results.md report", on_change="rerun")
            if report_exp.open:
                with report_exp:
                    st.code(re.sub(r"\r\n?", "\n", raw_report), language="markdown")
        else:
            st.info(
                "Benchmark report eval/results.md not found. Run `python eval/benchmark.py` to generate it.",
                icon=":material/info:",
            )
