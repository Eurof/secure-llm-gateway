"""OpenAI-compatible LLM client with deterministic offline mock fallback."""

from __future__ import annotations

import math
import re
import socket
import time
from dataclasses import dataclass
from urllib.parse import urlparse

from openai import OpenAI

from src.config import Settings
from src.schemas import RoutingTarget

_PLACEHOLDER_RE = re.compile(
    r"<(?:BANK_CARD|RU_PASSPORT|RU_SNILS|RU_INN|EMAIL|PHONE|FULL_NAME)_\d+>"
)
_CYRILLIC_RE = re.compile(r"[А-Яа-яЁё]")

_SYSTEM_PROMPT = (
    "You are an enterprise AI assistant operating behind Secure LLM Gateway. "
    "Sensitive entities in the user prompt have been replaced with placeholders such as "
    "<FULL_NAME_1>, <PHONE_1>, <EMAIL_1>, <BANK_CARD_1>, <RU_PASSPORT_1>, <RU_SNILS_1>, "
    "and <RU_INN_1>. Preserve every placeholder verbatim in your response when referring "
    "to those entities, and never attempt to guess the redacted values."
)


@dataclass(frozen=True)
class LLMCompletionResult:
    """Result returned by local, cloud, or offline mock LLM inference."""

    content: str
    tokens_in: int
    tokens_out: int
    estimated_cost_usd: float
    cloud_equivalent_cost_usd: float
    used_mock: bool


def estimate_tokens(text: str) -> int:
    """Estimate token count deterministically without requiring external tokenizers."""
    stripped = text.strip()
    if not stripped:
        return 0
    # Cyrillic text tends to have slightly more tokens per character than English.
    chars_per_token = 2.8 if _CYRILLIC_RE.search(stripped) else 3.8
    return max(1, math.ceil(len(stripped) / chars_per_token))


class GatewayLLMClient:
    """Executes sanitized prompts against local/cloud OpenAI-compatible APIs or offline mock."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._local_probe_cache: tuple[float, bool] | None = None

    def complete(
        self,
        *,
        target: RoutingTarget,
        model_name: str,
        sanitized_prompt: str,
    ) -> LLMCompletionResult:
        """Complete a sanitized prompt using live endpoint or offline mock fallback."""
        if target == "blocked":
            return LLMCompletionResult(
                content="",
                tokens_in=0,
                tokens_out=0,
                estimated_cost_usd=0.0,
                cloud_equivalent_cost_usd=0.0,
                used_mock=True,
            )

        mode = self.settings.LLM_MODE
        if mode != "mock" and self._can_call_live(target):
            try:
                return self._call_openai_compatible(
                    target=target,
                    model_name=model_name,
                    sanitized_prompt=sanitized_prompt,
                )
            except Exception:
                if mode == "live":
                    raise

        return self._mock_complete(
            target=target,
            model_name=model_name,
            sanitized_prompt=sanitized_prompt,
        )

    def _can_call_live(self, target: RoutingTarget) -> bool:
        if target == "cloud":
            return bool(self.settings.CLOUD_LLM_API_KEY.strip())
        if target == "local":
            base_url = self.settings.LOCAL_LLM_BASE_URL.strip()
            if not base_url:
                return False
            if self.settings.LLM_MODE == "live":
                return True
            return self._is_local_port_open(base_url)
        return False

    def _is_local_port_open(self, base_url: str) -> bool:
        now = time.monotonic()
        if self._local_probe_cache is not None:
            cached_at, is_open = self._local_probe_cache
            if now - cached_at < 5.0:
                return is_open

        parsed = urlparse(base_url)
        host = parsed.hostname or "127.0.0.1"
        if host == "localhost":
            host = "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        is_open = False
        try:
            with socket.create_connection(
                (host, port),
                timeout=self.settings.LOCAL_PROBE_TIMEOUT_SECONDS,
            ):
                is_open = True
        except OSError:
            is_open = False

        self._local_probe_cache = (now, is_open)
        return is_open

    def _call_openai_compatible(
        self,
        *,
        target: RoutingTarget,
        model_name: str,
        sanitized_prompt: str,
    ) -> LLMCompletionResult:
        if target == "local":
            base_url = self.settings.LOCAL_LLM_BASE_URL
            api_key = self.settings.LOCAL_LLM_API_KEY or "ollama"
        else:
            base_url = self.settings.CLOUD_LLM_BASE_URL
            api_key = self.settings.CLOUD_LLM_API_KEY

        client = OpenAI(
            base_url=base_url,
            api_key=api_key,
            timeout=self.settings.LLM_TIMEOUT_SECONDS,
        )
        completion = client.chat.completions.create(
            model=model_name,
            messages=[
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user", "content": sanitized_prompt},
            ],
            temperature=0.2,
        )
        content = completion.choices[0].message.content or ""
        usage = completion.usage
        tokens_in = (
            int(usage.prompt_tokens)
            if usage and usage.prompt_tokens
            else estimate_tokens(sanitized_prompt)
        )
        tokens_out = (
            int(usage.completion_tokens)
            if usage and usage.completion_tokens
            else estimate_tokens(content)
        )
        cost, cloud_equiv = self._calculate_cost(target, tokens_in, tokens_out)
        return LLMCompletionResult(
            content=content,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            estimated_cost_usd=cost,
            cloud_equivalent_cost_usd=cloud_equiv,
            used_mock=False,
        )

    def _mock_complete(
        self,
        *,
        target: RoutingTarget,
        model_name: str,
        sanitized_prompt: str,
    ) -> LLMCompletionResult:
        placeholders = list(dict.fromkeys(_PLACEHOLDER_RE.findall(sanitized_prompt)))
        is_russian = bool(_CYRILLIC_RE.search(sanitized_prompt))
        lower_prompt = sanitized_prompt.lower()

        if placeholders:
            joined = ", ".join(placeholders)
            if is_russian:
                if any(ph.startswith("<BANK_CARD_") for ph in placeholders):
                    content = (
                        f"[Безопасный ответ {model_name} ({target})]\n"
                        f"Запрос обработан с защитой конфиденциальных реквизитов ({joined}).\n"
                        f"Рекомендация: для операции по карте {self._first_of(placeholders, '<BANK_CARD_', joined)} "
                        f"используйте защищённый платёжный канал и подтверждение 3-D Secure."
                    )
                elif any(ph.startswith(("<RU_PASSPORT_", "<RU_SNILS_")) for ph in placeholders):
                    name_ref = self._first_of(placeholders, "<FULL_NAME_", "клиента")
                    phone_ref = self._first_of(placeholders, "<PHONE_", "контактный номер")
                    content = (
                        f"[Безопасный ответ {model_name} ({target})]\n"
                        f"Заявка для {name_ref} подготовлена. Идентификационные данные ({joined}) "
                        f"обработаны локально без передачи во внешнее облако.\n"
                        f"Уведомление о статусе можно направить по телефону {phone_ref}."
                    )
                else:
                    content = (
                        f"[Безопасный ответ {model_name} ({target})]\n"
                        f"Черновик ответа подготовлен для сущностей {joined}. "
                        f"Все защищённые поля сохранены в исходной структуре и готовы к обратной подстановке."
                    )
            else:
                if any(ph.startswith("<BANK_CARD_") for ph in placeholders):
                    card_ref = self._first_of(placeholders, "<BANK_CARD_", joined)
                    holder_ref = self._first_of(placeholders, "<FULL_NAME_", "the cardholder")
                    content = (
                        f"[Gateway Mock Response | {model_name} ({target})]\n"
                        f"Processed request safely for {holder_ref} regarding card {card_ref}. "
                        f"Redacted identifiers ({joined}) were kept masked throughout inference."
                    )
                elif any(ph.startswith("<EMAIL_") for ph in placeholders):
                    email_ref = self._first_of(placeholders, "<EMAIL_", joined)
                    name_ref = self._first_of(placeholders, "<FULL_NAME_", "Partner")
                    content = (
                        f"[Gateway Mock Response | {model_name} ({target})]\n"
                        f"Subject: Follow-up & Next Steps\n"
                        f"Hello {name_ref},\n"
                        f"Thank you for reaching out. We have sent the updated proposal summary to {email_ref} "
                        f"and confirmed all referenced contacts ({joined})."
                    )
                else:
                    content = (
                        f"[Gateway Mock Response | {model_name} ({target})]\n"
                        f"Request processed successfully using masked references ({joined}). "
                        f"No raw PII was exposed to the inference layer."
                    )
        else:
            if any(kw in lower_prompt for kw in ("python", "fastapi", "sql", "code", "docker", "код", "ошибк")):
                if is_russian:
                    content = (
                        f"[Ответ {model_name} ({target})]\n"
                        "Для повышения безопасности и надёжности сервиса используйте параметризованные "
                        "SQL-запросы, строгую валидацию входных схем через Pydantic v2 и явное закрытие "
                        "соединений с базой данных в блоках контекстного менеджера."
                    )
                else:
                    content = (
                        f"[Gateway Mock Response | {model_name} ({target})]\n"
                        "Recommended best practices: enforce strict Pydantic v2 input schemas, "
                        "use parameterized SQL queries to prevent injection, and isolate sensitive "
                        "workloads on an internal inference endpoint."
                    )
            else:
                if is_russian:
                    content = (
                        f"[Ответ {model_name} ({target})]\n"
                        "Запрос успешно выполнен без обнаружения персональных данных. "
                        "Маршрутизация соответствовала корпоративной политике безопасности."
                    )
                else:
                    content = (
                        f"[Gateway Mock Response | {model_name} ({target})]\n"
                        "Request completed cleanly with zero PII detected. "
                        "Execution complied with corporate routing and quota policies."
                    )

        tokens_in = estimate_tokens(sanitized_prompt)
        tokens_out = estimate_tokens(content)
        cost, cloud_equiv = self._calculate_cost(target, tokens_in, tokens_out)
        return LLMCompletionResult(
            content=content,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            estimated_cost_usd=cost,
            cloud_equivalent_cost_usd=cloud_equiv,
            used_mock=True,
        )

    def _calculate_cost(
        self,
        target: RoutingTarget,
        tokens_in: int,
        tokens_out: int,
    ) -> tuple[float, float]:
        cloud_equiv = round(
            (tokens_in / 1000.0) * self.settings.CLOUD_INPUT_COST_PER_1K_USD
            + (tokens_out / 1000.0) * self.settings.CLOUD_OUTPUT_COST_PER_1K_USD,
            6,
        )
        if target == "local":
            return 0.0, cloud_equiv
        return cloud_equiv, cloud_equiv

    @staticmethod
    def _first_of(placeholders: list[str], prefix: str, fallback: str) -> str:
        for ph in placeholders:
            if ph.startswith(prefix):
                return ph
        return fallback
