"""Security-aware routing engine for local vs. cloud LLM execution."""

from __future__ import annotations

from src.config import Settings
from src.schemas import PIIEntity, PolicyMode, PolicyRuleDescription, RoutingDecision
from src.security.pii import compute_risk_level


class PolicyRouter:
    """Routes sanitized prompts between local and cloud LLMs based on policy and risk."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def decide(
        self,
        sanitized_prompt: str,
        detected_pii: list[PIIEntity],
        policy_mode: PolicyMode,
        prefer_local: bool = False,
    ) -> RoutingDecision:
        """Select routing target, model name, and audit reason."""
        risk_level = compute_risk_level(detected_pii)
        local_model = self.settings.LOCAL_LLM_MODEL
        cloud_model = self.settings.CLOUD_LLM_MODEL
        is_simple = self._is_simple_query(sanitized_prompt)

        if policy_mode == "audit_only":
            if prefer_local:
                return RoutingDecision(
                    target="local",
                    model_name=local_model,
                    reason="audit_only_prefer_local",
                    risk_level=risk_level,
                )
            if is_simple and risk_level == "none":
                return RoutingDecision(
                    target="local",
                    model_name=local_model,
                    reason="audit_only_short_query_local",
                    risk_level=risk_level,
                )
            return RoutingDecision(
                target="cloud",
                model_name=cloud_model,
                reason="audit_only_cloud_passthrough",
                risk_level=risk_level,
            )

        if policy_mode == "strict":
            if risk_level == "critical":
                if (
                    self.settings.BLOCK_CRITICAL_PII_TO_CLOUD
                    and self.settings.STRICT_CRITICAL_PII_ACTION == "block"
                    and not prefer_local
                ):
                    return RoutingDecision(
                        target="blocked",
                        model_name="none",
                        reason="critical_pii_blocked_from_cloud",
                        risk_level="critical",
                    )
                return RoutingDecision(
                    target="local",
                    model_name=local_model,
                    reason="critical_pii_routed_to_local",
                    risk_level="critical",
                )

            if prefer_local:
                return RoutingDecision(
                    target="local",
                    model_name=local_model,
                    reason="prefer_local_requested",
                    risk_level=risk_level,
                )

            if risk_level == "high":
                return RoutingDecision(
                    target="local",
                    model_name=local_model,
                    reason="high_risk_pii_routed_to_local",
                    risk_level="high",
                )

            if is_simple and risk_level == "none":
                return RoutingDecision(
                    target="local",
                    model_name=local_model,
                    reason="short_query_cost_optimization",
                    risk_level="none",
                )

            if risk_level == "medium":
                return RoutingDecision(
                    target="cloud",
                    model_name=cloud_model,
                    reason="masked_medium_pii_routed_to_cloud",
                    risk_level="medium",
                )

            return RoutingDecision(
                target="cloud",
                model_name=cloud_model,
                reason="clean_query_routed_to_cloud",
                risk_level="none",
            )

        # balanced mode: all PII is masked beforehand, so sanitized cloud routing is allowed
        if prefer_local:
            return RoutingDecision(
                target="local",
                model_name=local_model,
                reason="prefer_local_requested",
                risk_level=risk_level,
            )

        if is_simple and risk_level == "none":
            return RoutingDecision(
                target="local",
                model_name=local_model,
                reason="short_query_cost_optimization",
                risk_level="none",
            )

        if risk_level != "none":
            return RoutingDecision(
                target="cloud",
                model_name=cloud_model,
                reason="masked_pii_allowed_to_cloud",
                risk_level=risk_level,
            )

        return RoutingDecision(
            target="cloud",
            model_name=cloud_model,
            reason="clean_query_routed_to_cloud",
            risk_level="none",
        )

    def _is_simple_query(self, prompt: str) -> bool:
        stripped = prompt.strip()
        if "```" in stripped:
            return False
        return len(stripped) <= self.settings.SHORT_PROMPT_CHAR_THRESHOLD

    @staticmethod
    def describe_policies() -> list[PolicyRuleDescription]:
        """Return structured descriptions of supported policy modes."""
        return [
            PolicyRuleDescription(
                policy_mode="strict",
                description=(
                    "Enterprise zero-trust DLP mode. Redacts all PII and prevents critical/high "
                    "risk data from leaving on-prem infrastructure."
                ),
                critical_pii_behavior="Force-routed to local LLM (or blocked if strict block enabled).",
                cloud_allowed=True,
            ),
            PolicyRuleDescription(
                policy_mode="balanced",
                description=(
                    "Productivity mode. Redacts all PII into reversible placeholders and permits "
                    "sanitized prompts to use cloud LLMs."
                ),
                critical_pii_behavior="Redacted to placeholders before cloud inference.",
                cloud_allowed=True,
            ),
            PolicyRuleDescription(
                policy_mode="audit_only",
                description=(
                    "Observability mode. Detects and logs PII classifications without altering "
                    "cloud vs. local routing decisions."
                ),
                critical_pii_behavior="Logged and redacted in audit storage; follows requested route.",
                cloud_allowed=True,
            ),
        ]
