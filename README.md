# Secure LLM Gateway

> **О проекте (RU):** Корпоративный AI-шлюз безопасности (guardrail proxy) на Python, FastAPI и SQLite между сотрудниками компании и локальными/облачными LLM. Шлюз автоматически находит и обратимо маскирует персональные данные (ФИО, телефоны, email, банковские карты с проверкой Луна, паспорта РФ, СНИЛС, ИНН), маршрутизирует запросы по политикам безопасности (`strict`, `balanced`, `audit_only`), контролирует rate limit и дневной бюджет команд, демаскирует ответ обратно для пользователя и сохраняет обезличенный аудит в SQLite.

Enterprise AI security proxy and DLP guardrail layer sitting between corporate users and local or cloud Large Language Models.

![Secure LLM Gateway Demo](assets/demo.png)

## Architecture

```text
+--------------------+      HTTPS / JSON      +---------------------------------------------------+
|  Corporate Client  | ---------------------> |              FastAPI Gateway (src/api)            |
|  / Streamlit UI    | <--------------------- |                 POST /v1/gateway/chat             |
+--------------------+   Unmasked Response    +-------------------------+-------------------------+
                                                                        |
                                                                        v
                                              +---------------------------------------------------+
                                              |          SecureLLMGateway (src/gateway)           |
                                              | 1. Sliding-window rate limit (SQLite)             |
                                              | 2. Team daily USD budget check (SQLite)           |
                                              | 3. Bilingual RU/EN PIIRedactor.redact()           |
                                              |    -> <FULL_NAME_1>, <BANK_CARD_1>, <PHONE_1>...  |
                                              | 4. PolicyRouter.decide()                          |
                                              +----+--------------------+--------------------+----+
                                                   |                    |                    |
                            critical/high (strict) |          sanitized |             policy |
                            or prefer_local/short  |     cloud-approved |         / quota    |
                                                   v                    v                    v
                                        +----------------+   +-------------------+   +-------------+
                                        |   Local LLM    |   |     Cloud LLM     |   |   Blocked   |
                                        | (Ollama / vLLM |   | (OpenAI-compat or |   |  403 / 402  |
                                        |  or mock mode) |   |  offline mock)    |   |    / 429    |
                                        +--------+-------+   +---------+---------+   +------+------+
                                                 |                     |                    |
                                                 +----------+----------+                    |
                                                            |                               |
                                                            v                               |
                                              +----------------------------------+          |
                                              | PIIRedactor.unmask() (in-memory) |          |
                                              | + Sanitized SQLite Audit Trail   | <--------+
                                              | (ZERO raw PII written to disk)   |
                                              +----------------------------------+
```

## Key Capabilities

- **Bilingual RU/EN PII Redaction (`src/security/pii.py`)**:
  - `BANK_CARD` (`critical`): Luhn checksum validation to eliminate false positives on arbitrary long integers.
  - `RU_PASSPORT` (`critical`): Russian series/number formats (`XXXX XXXXXX`, `XX XX XXXXXX`) and context-anchored 10-digit sequences.
  - `RU_SNILS` (`critical`): `XXX-XXX-XXX XX` with Federal Pension Fund checksum validation or explicit context.
  - `RU_INN` (`high`): 10-digit legal entity and 12-digit individual taxpayer IDs with context validation.
  - `EMAIL` (`medium`), `PHONE` (`medium`, Russian `+7`/`8` and international formats), `FULL_NAME` (`medium`, bilingual context/dictionary/patronymic heuristics).
  - Deterministic placeholder mapping (`<BANK_CARD_1>`, `<FULL_NAME_1>`, etc.) with single-pass collision-safe `unmask()`.
- **Policy-Based Routing (`src/security/router.py`)**:
  - `strict`: Forces `critical` and `high` PII to the local on-prem model (or blocks when configured via `STRICT_CRITICAL_PII_ACTION=block`), routes short/clean prompts locally for cost savings, and masks `medium` PII before cloud inference.
  - `balanced`: Redacts all PII into reversible placeholders and allows sanitized prompts to use cloud LLMs.
  - `audit_only`: Logs all detected PII classifications while passing requests along the requested route.
- **Tenant Quotas & Zero-Leak SQLite Audit (`src/storage/database.py`)**:
  - Pre-seeded corporate teams (`support`, `engineering`, `sales`, `finance`) with per-minute sliding-window rate limits and daily USD budget caps.
  - Sanitized `audit_logs` storing only redacted prompts, entity counts, entity types, token usage, cost, and latency—never raw PII.
- **Out-of-the-Box Offline Mock & Live OpenAI-Compatible Client (`src/llm/client.py`)**:
  - Works seamlessly without external API keys (`LLM_MODE=auto` or `mock`), generating realistic RU/EN responses referencing active placeholders for end-to-end unmasking demos.
  - Connects to live OpenAI-compatible local (Ollama/vLLM) and cloud endpoints when credentials/servers are available.

## Dashboard Preview

![Secure LLM Gateway Dashboard](assets/demo.png)

## Security Benchmark Results

Results produced by `python eval/benchmark.py` across the 16-scenario bilingual EN/RU evaluation suite ([eval/cases.json](eval/cases.json), full report in [eval/results.md](eval/results.md)):

| Metric | Score | Details |
| :--- | ---: | :--- |
| **PII Recall** | **100.0%** | 27 / 27 expected PII entities detected |
| **PII Precision** | **100.0%** | 27 / 27 detections true positive (0 FP) |
| **Zero Raw PII Leak Rate** | **100.0%** | 12 / 12 PII prompts stored without raw PII in SQLite |
| **Routing Policy Compliance** | **100.0%** | 16 / 16 routing decisions matched policy |

## Project Structure

```text
secure-llm-gateway/
├── .github/workflows/ci.yml   # GitHub Actions CI (ruff + py_compile + benchmark + pytest)
├── .streamlit/config.toml     # Dual-mode enterprise light/dark theme
├── assets/.gitkeep
├── eval/
│   ├── benchmark.py           # Automated security evaluation runner
│   ├── cases.json             # 16 bilingual EN/RU test scenarios
│   └── results.md             # Generated benchmark report
├── src/
│   ├── api/main.py            # FastAPI app with lifespan initialization & REST endpoints
│   ├── gateway/service.py     # SecureLLMGateway orchestration service
│   ├── llm/client.py          # OpenAI-compatible & offline mock LLM client
│   ├── security/
│   │   ├── pii.py             # Bilingual RU/EN PIIRedactor (Luhn, SNILS, passport, INN, phone, email, name)
│   │   └── router.py          # PolicyRouter (strict, balanced, audit_only)
│   ├── storage/database.py    # Thread-safe SQLite manager (tenants, audit_logs, rate_limit_events)
│   ├── config.py              # pydantic-settings configuration
│   └── schemas.py             # Strict Pydantic v2 API & telemetry models
├── tests/
│   ├── test_api.py            # FastAPI TestClient & Streamlit AppTest checks
│   ├── test_gateway.py        # Quotas, rate limits, unmasking, zero-leak SQLite tests
│   ├── test_pii.py            # PII detection, Luhn/SNILS checksums, unmasking tests
│   └── test_router.py         # Policy routing unit tests
├── ui/app.py                  # 3-tab Streamlit security dashboard & Plotly analytics
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
└── requirements.txt
```

## Quick Start

### 1. Local Setup (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

Linux / macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

### 2. Run Gateway API & Streamlit Dashboard

Start the FastAPI backend (Terminal 1):

```powershell
uvicorn src.api.main:app --reload --host 0.0.0.0 --port 8000
```

Start the Streamlit UI (Terminal 2):

```powershell
streamlit run ui/app.py --server.port 8501
```

- API Swagger Docs: `http://localhost:8000/docs`
- Streamlit Dashboard: `http://localhost:8501`

### 3. Run with Docker Compose

```bash
docker compose up --build
```

### 4. API Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Service liveness and model/runtime mode check |
| `GET` | `/policies` | Active security routing rules and per-team quotas |
| `POST` | `/v1/gateway/chat` | Main protected chat proxy endpoint |
| `POST` | `/v1/pii/inspect` | Inspect and redact PII without invoking an LLM |
| `GET` | `/v1/audit/logs` | Retrieve sanitized audit records (`team`, `routing_target`, `limit` filters) |
| `GET` | `/v1/analytics/summary` | Aggregated request, PII, routing, cost, and cloud savings telemetry |
| `POST` | `/v1/db/reset` | Reset demo audit logs and rate-limit events |

## Verification, Benchmark & Tests

Run the automated security benchmark, linter, UI compilation check, and test suite:

```powershell
python eval/benchmark.py
ruff check .
python -m py_compile ui/app.py
pytest
```
