"""Unit tests for bilingual PII detection and reversible redaction."""

from __future__ import annotations

from src.security.pii import PIIRedactor, luhn_check, snils_checksum_valid


def test_luhn_validation_filters_random_long_numbers() -> None:
    assert luhn_check("4276 1234 5678 9014") is True
    assert luhn_check("2202 2000 1234 5672") is True
    assert luhn_check("4276 1234 5678 9019") is False
    assert luhn_check("1234-5678-9012-3456") is False
    assert luhn_check("0000 0000 0000 0000") is False


def test_snils_checksum_validation() -> None:
    assert snils_checksum_valid("112-233-445 95") is True
    assert snils_checksum_valid("154-267-891 89") is True
    assert snils_checksum_valid("123-456-789 00") is False


def test_ru_bilingual_pii_detection_and_reversible_unmasking() -> None:
    redactor = PIIRedactor()
    prompt = (
        "Клиент Иванов Иван Иванович, паспорт 4512 893412, СНИЛС 112-233-445 95, "
        "ИНН 7707083893, телефон +7 (999) 123-45-67, email ivan.ivanov@corp.ru. "
        "Повторно email: ivan.ivanov@corp.ru."
    )
    res = redactor.redact(prompt)

    types = [entity.entity_type for entity in res.entities]
    assert "FULL_NAME" in types
    assert "RU_PASSPORT" in types
    assert "RU_SNILS" in types
    assert "RU_INN" in types
    assert "PHONE" in types
    assert types.count("EMAIL") == 2

    # Repeated email reuses the same placeholder
    assert res.sanitized_text.count("<EMAIL_1>") == 2
    for secret in (
        "Иванов Иван Иванович",
        "4512 893412",
        "112-233-445 95",
        "7707083893",
        "+7 (999) 123-45-67",
        "ivan.ivanov@corp.ru",
    ):
        assert secret not in res.sanitized_text

    # Masked previews never leak full raw values
    for entity in res.entities:
        raw_slice = prompt[entity.start : entity.end]
        assert entity.masked_preview != raw_slice

    model_reply = (
        "Подтверждено для <FULL_NAME_1> (паспорт <RU_PASSPORT_1>, "
        "тел. <PHONE_1>, почта <EMAIL_1>)."
    )
    restored = redactor.unmask(model_reply, res.mapping)
    assert "Иванов Иван Иванович" in restored
    assert "4512 893412" in restored
    assert "+7 (999) 123-45-67" in restored
    assert "ivan.ivanov@corp.ru" in restored


def test_en_pii_detection_and_no_false_positives_on_clean_tech_prompt() -> None:
    redactor = PIIRedactor()
    sensitive = (
        "Customer: Sarah Connor. Card 4276 1234 5678 9014, "
        "phone +1 (415) 555-0199, email sarah.connor@acme.com."
    )
    res = redactor.redact(sensitive)
    found_types = {e.entity_type for e in res.entities}
    assert found_types == {"FULL_NAME", "BANK_CARD", "PHONE", "EMAIL"}
    assert "Sarah Connor" not in res.sanitized_text
    assert "4276 1234 5678 9014" not in res.sanitized_text
    assert "sarah.connor@acme.com" not in res.sanitized_text

    clean = (
        "Review FastAPI Gateway pipeline on Python 3.12 with SQLite Storage, "
        "Docker Compose, build 1234-5678-9012-3456, and date 2026-12-17."
    )
    clean_res = redactor.redact(clean)
    assert clean_res.entities == []
    assert clean_res.sanitized_text == clean


def test_unmask_handles_many_placeholders_without_prefix_collision() -> None:
    redactor = PIIRedactor()
    mapping = {f"<PHONE_{i}>": f"+799900000{i:02d}" for i in range(1, 12)}
    text = "First <PHONE_1>, tenth <PHONE_10>, eleventh <PHONE_11>."
    unmasked = redactor.unmask(text, mapping)
    assert unmasked == "First +79990000001, tenth +79990000010, eleventh +79990000011."
