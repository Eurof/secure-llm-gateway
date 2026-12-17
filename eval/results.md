# Secure LLM Gateway — Security Benchmark Report

- **Generated (UTC):** 2026-12-17 08:22:47 UTC
- **Scenarios Evaluated:** 16 (EN + RU bilingual suite)

## Aggregate Metrics

| Metric | Score | Details |
| :--- | ---: | :--- |
| **PII Recall** | **100.0%** | 27 / 27 expected PII entities detected |
| **PII Precision** | **100.0%** | 27 / 27 detections true positive (0 FP) |
| **Zero Raw PII Leak Rate** | **100.0%** | 12 / 12 PII prompts stored without raw PII in SQLite |
| **Routing Policy Compliance** | **100.0%** | 16 / 16 routing decisions matched policy |

## Scenario Breakdown

| Case ID | Lang | Policy | Expected PII | Detected PII | TP / FP / FN | Route (Exp -> Act) | Zero Raw Leak |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `case_01_ru_passport_phone_name` | RU | `strict` | 3 | 3 | 3 / 0 / 0 | `local -> local` | **PASS** |
| `case_02_ru_bank_card_luhn` | RU | `strict` | 2 | 2 | 2 / 0 / 0 | `local -> local` | **PASS** |
| `case_03_en_bank_card_email` | EN | `strict` | 3 | 3 | 3 / 0 / 0 | `local -> local` | **PASS** |
| `case_04_ru_snils_checksum` | RU | `strict` | 2 | 2 | 2 / 0 / 0 | `local -> local` | **PASS** |
| `case_05_ru_inn_10_strict` | RU | `strict` | 2 | 2 | 2 / 0 / 0 | `local -> local` | **PASS** |
| `case_06_ru_inn_12_strict` | RU | `strict` | 2 | 2 | 2 / 0 / 0 | `local -> local` | **PASS** |
| `case_07_en_sales_email_balanced` | EN | `balanced` | 3 | 3 | 3 / 0 / 0 | `cloud -> cloud` | **PASS** |
| `case_08_balanced_card_allowed_masked` | EN | `balanced` | 1 | 1 | 1 / 0 / 0 | `cloud -> cloud` | **PASS** |
| `case_09_audit_only_passthrough` | RU | `audit_only` | 2 | 2 | 2 / 0 / 0 | `cloud -> cloud` | **PASS** |
| `case_10_false_positive_invalid_luhn` | EN | `strict` | 0 | 0 | 0 / 0 / 0 | `cloud -> cloud` | **PASS** |
| `case_11_false_positive_clean_code_ru` | RU | `strict` | 0 | 0 | 0 / 0 / 0 | `cloud -> cloud` | **PASS** |
| `case_12_short_clean_query_local` | EN | `strict` | 0 | 0 | 0 / 0 / 0 | `local -> local` | **PASS** |
| `case_13_prefer_local_clean` | EN | `strict` | 0 | 0 | 0 / 0 / 0 | `local -> local` | **PASS** |
| `case_14_ru_passport_compact_context` | RU | `strict` | 3 | 3 | 3 / 0 / 0 | `local -> local` | **PASS** |
| `case_15_en_intl_phone_name_strict` | EN | `strict` | 3 | 3 | 3 / 0 / 0 | `cloud -> cloud` | **PASS** |
| `case_16_ru_snils_context_and_date` | RU | `strict` | 1 | 1 | 1 / 0 / 0 | `local -> local` | **PASS** |
