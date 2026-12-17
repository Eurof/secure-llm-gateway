"""SQLite persistence layer for tenants, sanitized audit logs, and rate limiting."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path

from src.config import Settings
from src.schemas import (
    AnalyticsSummaryResponse,
    AuditLogEntry,
    TeamAnalytics,
    TenantPolicy,
)

# Relative team multipliers applied on top of configured defaults so test overrides scale naturally.
_DEFAULT_TEAM_SPECS: dict[str, tuple[float, float]] = {
    "support": (1.0, 1.0),
    "engineering": (2.0, 1.5),
    "sales": (1.0, 1.0),
    "finance": (1.6, 0.75),
}


class GatewayDatabase:
    """Thread-safe SQLite storage manager for Secure LLM Gateway."""

    def __init__(self, db_path: Path, settings: Settings) -> None:
        self.db_path = Path(db_path)
        self.settings = settings
        self._lock = threading.RLock()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            with closing(conn):
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA foreign_keys=ON;")
                yield conn
                conn.commit()
        finally:
            pass

    def init_db(self) -> None:
        """Create schema tables and seed default corporate teams if missing."""
        with self._lock, self._connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tenants (
                    team TEXT PRIMARY KEY,
                    daily_budget_usd REAL NOT NULL,
                    rate_limit_per_min INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    team TEXT NOT NULL,
                    policy_mode TEXT NOT NULL,
                    routing_target TEXT NOT NULL,
                    model_name TEXT NOT NULL,
                    pii_count INTEGER NOT NULL,
                    pii_types TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    tokens_in INTEGER NOT NULL,
                    tokens_out INTEGER NOT NULL,
                    estimated_cost_usd REAL NOT NULL,
                    cloud_equivalent_cost_usd REAL NOT NULL DEFAULT 0.0,
                    latency_ms REAL NOT NULL,
                    status TEXT NOT NULL,
                    sanitized_prompt TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rate_limit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT NOT NULL,
                    team TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs (timestamp);
                CREATE INDEX IF NOT EXISTS idx_audit_team ON audit_logs (team);
                CREATE INDEX IF NOT EXISTS idx_rate_limit_lookup
                    ON rate_limit_events (team, user_id, created_at);
                """
            )
            self._seed_default_tenants(conn)

    def _seed_default_tenants(self, conn: sqlite3.Connection) -> None:
        base_budget = self.settings.DEFAULT_DAILY_BUDGET_USD
        base_rate = self.settings.DEFAULT_RATE_LIMIT_PER_MIN
        for team, (budget_mult, rate_mult) in _DEFAULT_TEAM_SPECS.items():
            budget = round(max(0.0001, base_budget * budget_mult), 4)
            rate = max(1, int(round(base_rate * rate_mult)))
            conn.execute(
                """
                INSERT OR IGNORE INTO tenants (team, daily_budget_usd, rate_limit_per_min)
                VALUES (?, ?, ?)
                """,
                (team, budget, rate),
            )

    def upsert_tenant(
        self,
        team: str,
        daily_budget_usd: float,
        rate_limit_per_min: int,
    ) -> None:
        """Create or update a team's daily budget and per-minute rate limit."""
        normalized_team = team.strip().lower()
        with self._lock, self._connection() as conn:
            conn.execute(
                """
                INSERT INTO tenants (team, daily_budget_usd, rate_limit_per_min)
                VALUES (?, ?, ?)
                ON CONFLICT(team) DO UPDATE SET
                    daily_budget_usd = excluded.daily_budget_usd,
                    rate_limit_per_min = excluded.rate_limit_per_min
                """,
                (normalized_team, daily_budget_usd, rate_limit_per_min),
            )

    def get_tenant(self, team: str) -> TenantPolicy:
        """Return quota settings and current UTC daily spend for a team."""
        normalized_team = team.strip().lower()
        today_prefix = datetime.now(UTC).strftime("%Y-%m-%d")
        with self._lock, self._connection() as conn:
            row = conn.execute(
                "SELECT team, daily_budget_usd, rate_limit_per_min FROM tenants WHERE team = ?",
                (normalized_team,),
            ).fetchone()
            if row is None:
                budget = self.settings.DEFAULT_DAILY_BUDGET_USD
                rate_limit = self.settings.DEFAULT_RATE_LIMIT_PER_MIN
            else:
                budget = float(row["daily_budget_usd"])
                rate_limit = int(row["rate_limit_per_min"])

            spent = self._get_daily_spend_in_conn(conn, normalized_team, today_prefix)
            remaining = max(0.0, round(budget - spent, 6))
            return TenantPolicy(
                team=normalized_team,
                daily_budget_usd=budget,
                rate_limit_per_min=rate_limit,
                spent_today_usd=round(spent, 6),
                budget_remaining_usd=remaining,
            )

    def list_tenants(self) -> list[TenantPolicy]:
        """List all configured teams with their live daily budget usage."""
        today_prefix = datetime.now(UTC).strftime("%Y-%m-%d")
        with self._lock, self._connection() as conn:
            rows = conn.execute(
                "SELECT team, daily_budget_usd, rate_limit_per_min FROM tenants ORDER BY team ASC"
            ).fetchall()
            result: list[TenantPolicy] = []
            for row in rows:
                team_name = str(row["team"])
                budget = float(row["daily_budget_usd"])
                spent = self._get_daily_spend_in_conn(conn, team_name, today_prefix)
                result.append(
                    TenantPolicy(
                        team=team_name,
                        daily_budget_usd=budget,
                        rate_limit_per_min=int(row["rate_limit_per_min"]),
                        spent_today_usd=round(spent, 6),
                        budget_remaining_usd=max(0.0, round(budget - spent, 6)),
                    )
                )
            return result

    def check_and_consume_rate_limit(
        self,
        user_id: str,
        team: str,
        now_ts: float | None = None,
    ) -> tuple[bool, int]:
        """Enforce a 60-second sliding-window rate limit per (team, user_id)."""
        current_ts = now_ts if now_ts is not None else time.time()
        cutoff_ts = current_ts - 60.0
        normalized_team = team.strip().lower()
        normalized_user = user_id.strip()

        with self._lock, self._connection() as conn:
            row = conn.execute(
                "SELECT rate_limit_per_min FROM tenants WHERE team = ?",
                (normalized_team,),
            ).fetchone()
            limit = (
                int(row["rate_limit_per_min"])
                if row is not None
                else self.settings.DEFAULT_RATE_LIMIT_PER_MIN
            )

            conn.execute("DELETE FROM rate_limit_events WHERE created_at < ?", (cutoff_ts,))
            count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM rate_limit_events
                WHERE team = ? AND user_id = ? AND created_at >= ?
                """,
                (normalized_team, normalized_user, cutoff_ts),
            ).fetchone()
            used = int(count_row["cnt"]) if count_row is not None else 0

            if used >= limit:
                return False, 0

            conn.execute(
                "INSERT INTO rate_limit_events (user_id, team, created_at) VALUES (?, ?, ?)",
                (normalized_user, normalized_team, current_ts),
            )
            remaining = max(0, limit - used - 1)
            return True, remaining

    def get_rate_limit_remaining(
        self,
        user_id: str,
        team: str,
        now_ts: float | None = None,
    ) -> int:
        """Read remaining calls in the current 60-second sliding window without consuming."""
        current_ts = now_ts if now_ts is not None else time.time()
        cutoff_ts = current_ts - 60.0
        normalized_team = team.strip().lower()
        normalized_user = user_id.strip()

        with self._lock, self._connection() as conn:
            row = conn.execute(
                "SELECT rate_limit_per_min FROM tenants WHERE team = ?",
                (normalized_team,),
            ).fetchone()
            limit = (
                int(row["rate_limit_per_min"])
                if row is not None
                else self.settings.DEFAULT_RATE_LIMIT_PER_MIN
            )
            count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM rate_limit_events
                WHERE team = ? AND user_id = ? AND created_at >= ?
                """,
                (normalized_team, normalized_user, cutoff_ts),
            ).fetchone()
            used = int(count_row["cnt"]) if count_row is not None else 0
            return max(0, limit - used)

    def record_audit_log(
        self,
        *,
        request_id: str,
        timestamp: str,
        user_id: str,
        team: str,
        policy_mode: str,
        routing_target: str,
        model_name: str,
        pii_count: int,
        pii_types: list[str],
        risk_level: str,
        tokens_in: int,
        tokens_out: int,
        estimated_cost_usd: float,
        cloud_equivalent_cost_usd: float,
        latency_ms: float,
        status: str,
        sanitized_prompt: str,
    ) -> None:
        """Persist a sanitized request audit record (never stores raw PII)."""
        with self._lock, self._connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    request_id, timestamp, user_id, team, policy_mode, routing_target,
                    model_name, pii_count, pii_types, risk_level, tokens_in, tokens_out,
                    estimated_cost_usd, cloud_equivalent_cost_usd, latency_ms, status,
                    sanitized_prompt
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    timestamp,
                    user_id,
                    team.strip().lower(),
                    policy_mode,
                    routing_target,
                    model_name,
                    pii_count,
                    json.dumps(pii_types),
                    risk_level,
                    tokens_in,
                    tokens_out,
                    round(estimated_cost_usd, 6),
                    round(cloud_equivalent_cost_usd, 6),
                    round(latency_ms, 2),
                    status,
                    sanitized_prompt,
                ),
            )

    def query_audit_logs(
        self,
        team: str | None = None,
        routing_target: str | None = None,
        limit: int = 100,
    ) -> list[AuditLogEntry]:
        """Retrieve recent audit records with optional team and routing filters."""
        clauses: list[str] = []
        params: list[object] = []

        if team:
            clauses.append("team = ?")
            params.append(team.strip().lower())
        if routing_target:
            clauses.append("routing_target = ?")
            params.append(routing_target.strip().lower())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT request_id, timestamp, user_id, team, policy_mode, routing_target,
                   model_name, pii_count, pii_types, risk_level, tokens_in, tokens_out,
                   estimated_cost_usd, latency_ms, status, sanitized_prompt
            FROM audit_logs
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
        """
        params.append(limit)

        with self._lock, self._connection() as conn:
            rows = conn.execute(sql, params).fetchall()

        entries: list[AuditLogEntry] = []
        for row in rows:
            try:
                parsed_types = json.loads(row["pii_types"])
                if not isinstance(parsed_types, list):
                    parsed_types = []
            except json.JSONDecodeError:
                parsed_types = []

            entries.append(
                AuditLogEntry(
                    request_id=str(row["request_id"]),
                    timestamp=str(row["timestamp"]),
                    user_id=str(row["user_id"]),
                    team=str(row["team"]),
                    policy_mode=str(row["policy_mode"]),
                    routing_target=str(row["routing_target"]),
                    model_name=str(row["model_name"]),
                    pii_count=int(row["pii_count"]),
                    pii_types=[str(item) for item in parsed_types],
                    risk_level=str(row["risk_level"]),
                    tokens_in=int(row["tokens_in"]),
                    tokens_out=int(row["tokens_out"]),
                    estimated_cost_usd=float(row["estimated_cost_usd"]),
                    latency_ms=float(row["latency_ms"]),
                    status=str(row["status"]),
                    sanitized_prompt=str(row["sanitized_prompt"]),
                )
            )
        return entries

    def get_analytics_summary(self) -> AnalyticsSummaryResponse:
        """Compute aggregate request, PII, routing, cost, and savings metrics."""
        today_prefix = datetime.now(UTC).strftime("%Y-%m-%d")
        with self._lock, self._connection() as conn:
            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_requests,
                    SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_requests,
                    SUM(CASE WHEN status != 'completed' THEN 1 ELSE 0 END) AS blocked_requests,
                    COALESCE(SUM(pii_count), 0) AS pii_entities_redacted,
                    SUM(CASE WHEN routing_target = 'local' AND status = 'completed' THEN 1 ELSE 0 END) AS local_requests,
                    SUM(CASE WHEN routing_target = 'cloud' AND status = 'completed' THEN 1 ELSE 0 END) AS cloud_requests,
                    COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost_usd,
                    COALESCE(SUM(
                        CASE
                            WHEN routing_target = 'local' AND status = 'completed'
                            THEN cloud_equivalent_cost_usd - estimated_cost_usd
                            ELSE 0.0
                        END
                    ), 0.0) AS estimated_cloud_savings_usd
                FROM audit_logs
                """
            ).fetchone()

            total_requests = int(agg["total_requests"] or 0)
            completed_requests = int(agg["completed_requests"] or 0)
            blocked_requests = int(agg["blocked_requests"] or 0)
            pii_entities_redacted = int(agg["pii_entities_redacted"] or 0)
            local_requests = int(agg["local_requests"] or 0)
            cloud_requests = int(agg["cloud_requests"] or 0)
            total_cost_usd = round(float(agg["total_cost_usd"] or 0.0), 6)
            estimated_savings = round(max(0.0, float(agg["estimated_cloud_savings_usd"] or 0.0)), 6)

            routed_total = local_requests + cloud_requests
            local_share_pct = round((local_requests / routed_total) * 100.0, 1) if routed_total else 0.0
            cloud_share_pct = round((cloud_requests / routed_total) * 100.0, 1) if routed_total else 0.0

            pii_by_type: dict[str, int] = {}
            for row in conn.execute("SELECT pii_types FROM audit_logs").fetchall():
                try:
                    types_list = json.loads(row["pii_types"])
                except json.JSONDecodeError:
                    continue
                for entity_type in types_list:
                    key = str(entity_type)
                    pii_by_type[key] = pii_by_type.get(key, 0) + 1

            tenant_rows = conn.execute(
                "SELECT team, daily_budget_usd FROM tenants ORDER BY team ASC"
            ).fetchall()
            tenant_budgets = {str(r["team"]): float(r["daily_budget_usd"]) for r in tenant_rows}

            team_rows = conn.execute(
                """
                SELECT
                    team,
                    COUNT(*) AS requests,
                    COALESCE(SUM(pii_count), 0) AS pii_redacted,
                    COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost_usd
                FROM audit_logs
                GROUP BY team
                ORDER BY team ASC
                """
            ).fetchall()

            seen_teams: set[str] = set()
            by_team: list[TeamAnalytics] = []
            for row in team_rows:
                team_name = str(row["team"])
                seen_teams.add(team_name)
                budget = tenant_budgets.get(team_name, self.settings.DEFAULT_DAILY_BUDGET_USD)
                spent_today = self._get_daily_spend_in_conn(conn, team_name, today_prefix)
                by_team.append(
                    TeamAnalytics(
                        team=team_name,
                        requests=int(row["requests"]),
                        pii_redacted=int(row["pii_redacted"]),
                        total_cost_usd=round(float(row["total_cost_usd"]), 6),
                        daily_budget_usd=budget,
                        budget_remaining_usd=max(0.0, round(budget - spent_today, 6)),
                    )
                )

            for team_name, budget in tenant_budgets.items():
                if team_name not in seen_teams:
                    by_team.append(
                        TeamAnalytics(
                            team=team_name,
                            requests=0,
                            pii_redacted=0,
                            total_cost_usd=0.0,
                            daily_budget_usd=budget,
                            budget_remaining_usd=budget,
                        )
                    )
            by_team.sort(key=lambda item: item.team)

        return AnalyticsSummaryResponse(
            total_requests=total_requests,
            completed_requests=completed_requests,
            blocked_requests=blocked_requests,
            pii_entities_redacted=pii_entities_redacted,
            local_requests=local_requests,
            cloud_requests=cloud_requests,
            local_share_pct=local_share_pct,
            cloud_share_pct=cloud_share_pct,
            total_cost_usd=total_cost_usd,
            estimated_cloud_savings_usd=estimated_savings,
            pii_by_type=pii_by_type,
            by_team=by_team,
        )

    def reset_demo_data(self) -> tuple[int, int]:
        """Clear audit logs and rate-limit events while keeping tenant policies."""
        with self._lock, self._connection() as conn:
            audit_count = int(conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0])
            rate_count = int(conn.execute("SELECT COUNT(*) FROM rate_limit_events").fetchone()[0])
            conn.execute("DELETE FROM audit_logs")
            conn.execute("DELETE FROM rate_limit_events")
            return audit_count, rate_count

    @staticmethod
    def _get_daily_spend_in_conn(
        conn: sqlite3.Connection,
        team: str,
        today_prefix: str,
    ) -> float:
        row = conn.execute(
            """
            SELECT COALESCE(SUM(estimated_cost_usd), 0.0) AS spent
            FROM audit_logs
            WHERE team = ? AND timestamp LIKE ?
            """,
            (team, f"{today_prefix}%"),
        ).fetchone()
        return float(row["spent"]) if row is not None else 0.0
