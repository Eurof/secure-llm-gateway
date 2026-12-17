"""Automated bilingual security benchmark for Secure LLM Gateway."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.config import Settings  # noqa: E402
from src.gateway.service import SecureLLMGateway  # noqa: E402
from src.schemas import GatewayChatRequest  # noqa: E402
from src.storage.database import GatewayDatabase  # noqa: E402


@dataclass
class CaseResult:
    """Per-case security benchmark result."""

    case_id: str
    language: str
    policy_mode: str
    expected_count: int
    detected_count: int
    tp: int
    fp: int
    fn: int
    raw_leak_detected: bool
    expected_target: str
    actual_target: str
    routing_compliant: bool


def run_benchmark(
    cases_path: Path | None = None,
    output_path: Path | None = None,
) -> dict[str, object]:
    """Execute all benchmark scenarios against an isolated gateway instance."""
    resolved_cases_path = cases_path or (PROJECT_ROOT / "eval" / "cases.json")
    resolved_output_path = output_path or (PROJECT_ROOT / "eval" / "results.md")

    with resolved_cases_path.open("r", encoding="utf-8") as fh:
        cases = json.load(fh)

    results: list[CaseResult] = []
    total_tp = 0
    total_fp = 0
    total_fn = 0
    leak_cases = 0
    pii_bearing_cases = 0
    routing_compliant_count = 0

    with tempfile.TemporaryDirectory() as tmp_dir:
        db_path = Path(tmp_dir) / "benchmark.db"
        settings = Settings(
            DATABASE_PATH=str(db_path),
            LLM_MODE="mock",
            DEFAULT_RATE_LIMIT_PER_MIN=100,
            DEFAULT_DAILY_BUDGET_USD=100.0,
        )
        database = GatewayDatabase(db_path, settings)
        database.init_db()
        gateway = SecureLLMGateway(settings=settings, database=database)

        for case in cases:
            req = GatewayChatRequest(
                user_id=case["user_id"],
                team=case["team"],
                prompt=case["prompt"],
                prefer_local=case["prefer_local"],
                unmask_response=True,
                policy_mode=case["policy_mode"],
            )
            response = gateway.handle_chat(req)

            expected_items = case["expected_pii"]
            detected_entities = response.detected_pii

            # Match expected PII items against detected spans by entity_type + raw text.
            matched_detected_indices: set[int] = set()
            tp = 0
            for exp in expected_items:
                exp_type = exp["entity_type"]
                exp_raw = exp["raw_value"]
                matched_idx = None
                for idx, det in enumerate(detected_entities):
                    if idx in matched_detected_indices:
                        continue
                    det_raw = case["prompt"][det.start : det.end]
                    if det.entity_type == exp_type and (
                        det_raw == exp_raw or exp_raw in det_raw or det_raw in exp_raw
                    ):
                        matched_idx = idx
                        break
                if matched_idx is not None:
                    matched_detected_indices.add(matched_idx)
                    tp += 1

            fn = len(expected_items) - tp
            fp = len(detected_entities) - len(matched_detected_indices)

            total_tp += tp
            total_fp += fp
            total_fn += fn

            # Verify zero raw PII leaked into sanitized prompt or SQLite audit_logs
            raw_leak = False
            if expected_items:
                pii_bearing_cases += 1
                with closing(sqlite3.connect(db_path)) as conn:
                    row = conn.execute(
                        "SELECT sanitized_prompt, pii_types FROM audit_logs WHERE request_id = ?",
                        (response.request_id,),
                    ).fetchone()
                stored_prompt = str(row[0]) if row else ""
                for exp in expected_items:
                    raw_val = exp["raw_value"]
                    if raw_val in response.sanitized_prompt or raw_val in stored_prompt:
                        raw_leak = True
                        break
                if raw_leak:
                    leak_cases += 1

            routing_ok = response.routing.target == case["expected_target"]
            if routing_ok:
                routing_compliant_count += 1

            results.append(
                CaseResult(
                    case_id=case["id"],
                    language=case["language"].upper(),
                    policy_mode=case["policy_mode"],
                    expected_count=len(expected_items),
                    detected_count=len(detected_entities),
                    tp=tp,
                    fp=fp,
                    fn=fn,
                    raw_leak_detected=raw_leak,
                    expected_target=case["expected_target"],
                    actual_target=response.routing.target,
                    routing_compliant=routing_ok,
                )
            )

    recall = (total_tp / (total_tp + total_fn)) * 100.0 if (total_tp + total_fn) else 100.0
    precision = (total_tp / (total_tp + total_fp)) * 100.0 if (total_tp + total_fp) else 100.0
    zero_leak_rate = (
        ((pii_bearing_cases - leak_cases) / pii_bearing_cases) * 100.0
        if pii_bearing_cases
        else 100.0
    )
    routing_compliance = (routing_compliant_count / len(cases)) * 100.0 if cases else 100.0

    report_lines = [
        "# Secure LLM Gateway — Security Benchmark Report",
        "",
        f"- **Generated (UTC):** {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- **Scenarios Evaluated:** {len(cases)} (EN + RU bilingual suite)",
        "",
        "## Aggregate Metrics",
        "",
        "| Metric | Score | Details |",
        "| :--- | ---: | :--- |",
        f"| **PII Recall** | **{recall:.1f}%** | {total_tp} / {total_tp + total_fn} expected PII entities detected |",
        f"| **PII Precision** | **{precision:.1f}%** | {total_tp} / {total_tp + total_fp} detections true positive ({total_fp} FP) |",
        f"| **Zero Raw PII Leak Rate** | **{zero_leak_rate:.1f}%** | {pii_bearing_cases - leak_cases} / {pii_bearing_cases} PII prompts stored without raw PII in SQLite |",
        f"| **Routing Policy Compliance** | **{routing_compliance:.1f}%** | {routing_compliant_count} / {len(cases)} routing decisions matched policy |",
        "",
        "## Scenario Breakdown",
        "",
        "| Case ID | Lang | Policy | Expected PII | Detected PII | TP / FP / FN | Route (Exp -> Act) | Zero Raw Leak |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for res in results:
        leak_badge = "FAIL" if res.raw_leak_detected else "PASS"
        route_badge = f"{res.expected_target} -> {res.actual_target}"
        if not res.routing_compliant:
            route_badge += " (MISMATCH)"
        report_lines.append(
            f"| `{res.case_id}` | {res.language} | `{res.policy_mode}` | "
            f"{res.expected_count} | {res.detected_count} | "
            f"{res.tp} / {res.fp} / {res.fn} | `{route_badge}` | **{leak_badge}** |"
        )

    report_lines.append("")
    resolved_output_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_output_path.write_text("\n".join(report_lines), encoding="utf-8")

    summary = {
        "total_cases": len(cases),
        "pii_recall_pct": round(recall, 2),
        "pii_precision_pct": round(precision, 2),
        "zero_raw_pii_leak_rate_pct": round(zero_leak_rate, 2),
        "routing_policy_compliance_pct": round(routing_compliance, 2),
        "report_path": str(resolved_output_path),
    }
    return summary


if __name__ == "__main__":
    metrics = run_benchmark()
    print(json.dumps(metrics, indent=2))
