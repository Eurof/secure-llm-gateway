"""Deterministic bilingual (RU/EN) PII detector and reversible redactor."""

from __future__ import annotations

import re
from dataclasses import dataclass

from src.schemas import PIIEntity, PIIEntityType, PIISeverity, RiskLevel

# Priority order resolves overlapping matches deterministically (lower = higher priority).
ENTITY_PRIORITY: dict[PIIEntityType, int] = {
    "BANK_CARD": 1,
    "RU_SNILS": 2,
    "RU_PASSPORT": 3,
    "RU_INN": 4,
    "EMAIL": 5,
    "PHONE": 6,
    "FULL_NAME": 7,
}

ENTITY_SEVERITY: dict[PIIEntityType, PIISeverity] = {
    "BANK_CARD": "critical",
    "RU_PASSPORT": "critical",
    "RU_SNILS": "critical",
    "RU_INN": "high",
    "EMAIL": "medium",
    "PHONE": "medium",
    "FULL_NAME": "medium",
}

# Compiled regex patterns
_CARD_RE = re.compile(
    r"(?<!\d)(?:\d{4}(?:[ -]\d{4}){3}(?:[ -]\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19})(?!\d)"
)
_SNILS_FORMATTED_RE = re.compile(r"(?<!\d)\d{3}[- ]\d{3}[- ]\d{3}[- ]\d{2}(?!\d)")
_SNILS_RAW_RE = re.compile(r"(?<!\d)\d{11}(?!\d)")
_SNILS_CONTEXT_RE = re.compile(r"(?:снилс|snils)", re.IGNORECASE)

_PASSPORT_SPACED_RE = re.compile(r"(?<!\d)(?:\d{4}[-\s№#]+\d{6}|\d{2}\s+\d{2}\s+\d{6})(?!\d)")
_PASSPORT_RAW_RE = re.compile(r"(?<!\d)\d{10}(?!\d)")
_PASSPORT_CONTEXT_RE = re.compile(
    r"(?:паспорт\w*|сери[яи]\s*(?:и\s*номер)?|passport(?:\s*(?:no|num|number|#))?)",
    re.IGNORECASE,
)
_NON_PASSPORT_BEFORE_RE = re.compile(
    r"(?:инн|inn|снилс|snils|заказ\w*|order|ticket|invoice|счет\w*|id|#)\s*[:№\-]?\s*$",
    re.IGNORECASE,
)

_INN_RE = re.compile(r"(?<!\d)(?:\d{12}|\d{10})(?!\d)")
_INN_CONTEXT_RE = re.compile(
    r"(?:инн|inn|налогоплательщик\w*|tax(?:\s*payer)?\s*id)",
    re.IGNORECASE,
)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])"
)

_PHONE_PLUS_RE = re.compile(
    r"(?<!\d)\+\d{1,3}[\s.-]?(?:\(\d{2,5}\)|\d{2,5})(?:[\s.-]?\d{2,4}){2,4}(?!\d)"
)
_PHONE_RU_8_FORMATTED_RE = re.compile(
    r"(?<!\d)8(?:[\s-]?\(\d{3,4}\)[\s-]?\d{2,3}[\s-]?\d{2}[\s-]?\d{2}|[\s-]\d{3}[\s-]\d{3}[\s-]\d{2}[\s-]\d{2})(?!\d)"
)
_PHONE_RU_8_COMPACT_RE = re.compile(
    r"(?<!\d)8(?:9\d{9}|800\d{7}|495\d{7}|499\d{7}|812\d{7})(?!\d)"
)
_PHONE_PAREN_RE = re.compile(r"(?<!\d)\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)")

# Name detection patterns and dictionaries
_RU_PATRONYMIC_FIO_RE = re.compile(
    r"\b([А-ЯЁ][а-яё]{1,30}(?:-[А-ЯЁ][а-яё]{1,30})?)\s+"
    r"([А-ЯЁ][а-яё]{1,30}(?:-[А-ЯЁ][а-яё]{1,30})?)\s+"
    r"([А-ЯЁ][а-яё]{2,30}(?:ович|евич|ич|овна|евна|ична|инична)(?:а|у|ом|е|ы|ой)?)\b"
)

_RU_CONTEXT_NAME_RE = re.compile(
    r"(?<![А-ЯЁа-яёA-Za-z])"
    r"(?i:клиент(?:а|у|ом|е)?|сотрудник(?:а|у|ом|е)?|менеджер(?:а|у|ом|е)?|"
    r"руководител(?:ь|я|ю|ем|е)|директор(?:а|у|ом|е)?|пользовател(?:ь|я|ю|ем|е)|"
    r"заявител(?:ь|я|ю|ем|е)|пациент(?:а|у|ом|е)?|получател(?:ь|я|ю|ем|е)|"
    r"отправител(?:ь|я|ю|ем|е)|владел(?:ец|ьца|ьцу|ьцем)|держател(?:ь|я|ю|ем|е)|"
    r"граждан(?:ин|ка|ина|ки)|контактн\w*\s+лиц\w*|меня\s+зовут|зовут|"
    r"ф\.?и\.?о\.?|имя|паспорт(?:\s+на\s+имя)?|уважаем(?:ый|ая))"
    r"(?:\s*[:\-—]\s*|\s+)"
    r"([А-ЯЁ][а-яё]{1,30}(?:-[А-ЯЁ][а-яё]{1,30})?"
    r"(?:\s+[А-ЯЁ][а-яё]{1,30}(?:-[А-ЯЁ][а-яё]{1,30})?){1,2})"
    r"(?![А-ЯЁа-яё])"
)

_EN_CONTEXT_NAME_RE = re.compile(
    r"(?<![A-Za-z])"
    r"(?i:customer|client|employee|staff\s+member|manager|director|applicant|patient|"
    r"recipient|sender|owner|cardholder|holder|my\s+name\s+is|i\s+am|i'm|"
    r"full\s+name|name|contact(?:\s+person)?|dear|mr\.?|mrs\.?|ms\.?|dr\.?)"
    r"(?:\s*[:\-—]\s*|\s+(?i:is\s+)?)"
    r"([A-Z][a-z]{1,30}(?:-[A-Z][a-z]{1,30})?"
    r"(?:\s+[A-Z][a-z]{1,30}(?:-[A-Z][a-z]{1,30})?){1,2})"
    r"(?![A-Za-z])"
)

_RU_TWO_CAP_WORDS_RE = re.compile(
    r"(?<![А-ЯЁа-яё])([А-ЯЁ][а-яё]{1,30}(?:-[А-ЯЁ][а-яё]{1,30})?)\s+"
    r"([А-ЯЁ][а-яё]{1,30}(?:-[А-ЯЁ][а-яё]{1,30})?)(?![А-ЯЁа-яё])"
)

_EN_TWO_CAP_WORDS_RE = re.compile(
    r"(?<![A-Za-z])([A-Z][a-z]{1,30}(?:-[A-Z][a-z]{1,30})?)\s+"
    r"([A-Z][a-z]{1,30}(?:-[A-Z][a-z]{1,30})?)(?![A-Za-z])"
)


def _expand_ru_first_names() -> set[str]:
    """Generate common Russian first-name forms across standard grammatical cases."""
    forms: set[str] = set()
    # Hard/soft consonant male stems -> + "", "а", "у", "ом", "е"
    masc_consonant = (
        "александр",
        "антон",
        "артем",
        "артём",
        "борис",
        "вадим",
        "валентин",
        "виктор",
        "владимир",
        "владислав",
        "вячеслав",
        "денис",
        "егор",
        "иван",
        "кирилл",
        "константин",
        "леонид",
        "максим",
        "михаил",
        "олег",
        "роман",
        "руслан",
        "станислав",
        "степан",
        "тимур",
        "федор",
        "фёдор",
        "ярослав",
    )
    for stem in masc_consonant:
        forms.update({stem, f"{stem}а", f"{stem}у", f"{stem}ом", f"{stem}е"})

    # Male -й / -ь stems
    masc_soft = ("алексей", "андрей", "василий", "виталий", "георгий", "григорий", "дмитрий", "евгений", "николай", "сергей", "юрий")
    for name in masc_soft:
        base = name[:-1]
        forms.update({name, f"{base}я", f"{base}ю", f"{base}ем", f"{base}е"})
    forms.update({"игорь", "игоря", "игорю", "игорем", "игоре", "павел", "павла", "павлу", "павлом", "павле"})
    forms.update({"илья", "ильи", "илье", "илью", "ильей", "ильёй", "никита", "никиты", "никите", "никиту", "никитой"})

    # Female -а / -я stems
    fem_a = (
        "алина",
        "алла",
        "анна",
        "валентина",
        "вера",
        "вероника",
        "галина",
        "екатерина",
        "елена",
        "елизавета",
        "инна",
        "ирина",
        "лара",
        "лариса",
        "людмила",
        "марина",
        "надежда",
        "оксана",
        "ольга",
        "полина",
        "светлана",
        "татьяна",
    )
    for name in fem_a:
        base = name[:-1]
        forms.update({name, f"{base}ы", f"{base}и", f"{base}е", f"{base}у", f"{base}ой"})

    fem_ya = ("анастасия", "валерия", "виктория", "дарья", "ксения", "мария", "наталья", "наталия", "софия", "софья", "юлия")
    for name in fem_ya:
        base = name[:-1]
        forms.update({name, f"{base}и", f"{base}е", f"{base}ю", f"{base}ей", f"{base}ёй"})

    return forms


_RU_FIRST_NAMES = _expand_ru_first_names()

_EN_FIRST_NAMES = {
    "abigail",
    "adam",
    "alex",
    "alexander",
    "alice",
    "amanda",
    "amelia",
    "andrew",
    "anna",
    "anthony",
    "ashley",
    "benjamin",
    "bob",
    "brian",
    "charlotte",
    "christopher",
    "daniel",
    "david",
    "dmitry",
    "elena",
    "elizabeth",
    "emily",
    "emma",
    "ethan",
    "evelyn",
    "george",
    "grace",
    "hannah",
    "harper",
    "henry",
    "ivan",
    "jacob",
    "james",
    "jane",
    "jason",
    "jennifer",
    "jessica",
    "john",
    "joseph",
    "katherine",
    "kevin",
    "laura",
    "liam",
    "lucas",
    "maria",
    "mark",
    "mason",
    "matthew",
    "michael",
    "natalia",
    "nathan",
    "nicholas",
    "noah",
    "olivia",
    "paul",
    "peter",
    "rachel",
    "rebecca",
    "richard",
    "robert",
    "ryan",
    "samuel",
    "sarah",
    "sergey",
    "sophia",
    "steven",
    "thomas",
    "victor",
    "victoria",
    "william",
}

_NON_NAME_WORDS = {
    # English technical / corporate / generic nouns
    "about",
    "account",
    "agency",
    "agreement",
    "analytics",
    "api",
    "april",
    "august",
    "avenue",
    "bank",
    "branch",
    "card",
    "center",
    "city",
    "client",
    "cloud",
    "code",
    "company",
    "compose",
    "contract",
    "corp",
    "corporation",
    "customer",
    "dashboard",
    "data",
    "database",
    "december",
    "department",
    "design",
    "docker",
    "document",
    "email",
    "employee",
    "engine",
    "enterprise",
    "error",
    "fastapi",
    "february",
    "friday",
    "gateway",
    "group",
    "http",
    "https",
    "inc",
    "inn",
    "institute",
    "invoice",
    "january",
    "json",
    "july",
    "june",
    "limited",
    "linux",
    "llc",
    "llm",
    "login",
    "ltd",
    "manager",
    "march",
    "mastercard",
    "may",
    "ministry",
    "model",
    "monday",
    "moscow",
    "november",
    "october",
    "order",
    "passport",
    "payment",
    "phone",
    "pipeline",
    "policy",
    "portal",
    "postgres",
    "postgresql",
    "project",
    "proxy",
    "python",
    "query",
    "report",
    "request",
    "response",
    "road",
    "router",
    "russia",
    "saturday",
    "script",
    "security",
    "september",
    "server",
    "service",
    "session",
    "snils",
    "solutions",
    "sql",
    "sqlite",
    "street",
    "streamlit",
    "studio",
    "summary",
    "sunday",
    "support",
    "system",
    "systems",
    "team",
    "technologies",
    "ticket",
    "thursday",
    "tuesday",
    "university",
    "user",
    "visa",
    "wednesday",
    "windows",
    # Russian technical / corporate / generic nouns
    "август",
    "августа",
    "адрес",
    "акт",
    "апрель",
    "апреля",
    "банк",
    "банка",
    "база",
    "вечер",
    "воскресенье",
    "вторник",
    "выписка",
    "газпром",
    "город",
    "данные",
    "декабрь",
    "декабря",
    "день",
    "департамент",
    "директор",
    "договор",
    "договора",
    "документ",
    "доступ",
    "запрос",
    "заявка",
    "заявление",
    "имя",
    "инн",
    "институт",
    "июль",
    "июля",
    "июнь",
    "июня",
    "карта",
    "карты",
    "клиент",
    "клиента",
    "код",
    "компания",
    "компании",
    "контракт",
    "логин",
    "май",
    "мая",
    "март",
    "марта",
    "менеджер",
    "министерство",
    "модель",
    "москва",
    "москвы",
    "номер",
    "ноябрь",
    "ноября",
    "облако",
    "октябрь",
    "октября",
    "оплата",
    "отдел",
    "отчет",
    "отчёт",
    "ошибка",
    "пароль",
    "паспорт",
    "паспорта",
    "платеж",
    "платёж",
    "политика",
    "пользователь",
    "понедельник",
    "почта",
    "проект",
    "прокси",
    "пятница",
    "работа",
    "россия",
    "россии",
    "руководитель",
    "санкт",
    "сбербанк",
    "сентябрь",
    "сентября",
    "сервер",
    "сервис",
    "серия",
    "система",
    "снилс",
    "сотрудник",
    "сотрудника",
    "среда",
    "суббота",
    "счет",
    "счёт",
    "счета",
    "телефон",
    "утро",
    "февраль",
    "февраля",
    "федеральный",
    "фио",
    "четверг",
    "шлюз",
    "январь",
    "января",
    "яндекс",
}


@dataclass(frozen=True)
class _RawCandidate:
    start: int
    end: int
    entity_type: PIIEntityType
    severity: PIISeverity


@dataclass(frozen=True)
class RedactionResult:
    """Output of PII inspection and reversible redaction."""

    sanitized_text: str
    entities: list[PIIEntity]
    mapping: dict[str, str]


def luhn_check(number: str) -> bool:
    """Validate payment card numbers with the Luhn checksum algorithm."""
    digits = re.sub(r"\D", "", number)
    if not (13 <= len(digits) <= 19) or len(set(digits)) <= 1:
        return False

    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def snils_checksum_valid(number: str) -> bool:
    """Validate 11-digit Russian SNILS control digits."""
    digits = re.sub(r"\D", "", number)
    if len(digits) != 11 or len(set(digits)) <= 1:
        return False

    base_digits = [int(ch) for ch in digits[:9]]
    control = int(digits[9:11])
    weighted_sum = sum(digit * (9 - idx) for idx, digit in enumerate(base_digits))

    if weighted_sum < 100:
        expected = weighted_sum
    elif weighted_sum in (100, 101):
        expected = 0
    else:
        remainder = weighted_sum % 101
        expected = 0 if remainder == 100 else remainder

    return control == expected


def inn_checksum_valid(number: str) -> bool:
    """Validate 10- or 12-digit Russian INN control digits."""
    digits = re.sub(r"\D", "", number)
    if len(digits) == 10:
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        checksum = sum(int(digits[i]) * weights[i] for i in range(9)) % 11 % 10
        return checksum == int(digits[9])
    if len(digits) == 12:
        w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        d11 = sum(int(digits[i]) * w11[i] for i in range(10)) % 11 % 10
        d12 = sum(int(digits[i]) * w12[i] for i in range(11)) % 11 % 10
        return d11 == int(digits[10]) and d12 == int(digits[11])
    return False


def _is_ru_first_name(word: str) -> bool:
    lower = word.lower()
    return lower in _RU_FIRST_NAMES and lower not in _NON_NAME_WORDS


def _is_en_first_name(word: str) -> bool:
    lower = word.lower()
    return lower in _EN_FIRST_NAMES and lower not in _NON_NAME_WORDS


def _tokens_valid_for_name(tokens: list[str]) -> bool:
    if not (2 <= len(tokens) <= 3):
        return False
    for token in tokens:
        lower = token.lower()
        if lower in _NON_NAME_WORDS or len(token) < 2:
            return False
        if token.isupper():
            return False
    return True


def _build_masked_preview(entity_type: PIIEntityType, raw_value: str) -> str:
    """Create a partial masked preview that never exposes full raw PII."""
    if entity_type == "BANK_CARD":
        digits = re.sub(r"\D", "", raw_value)
        return f"{digits[:4]} **** **** {digits[-4:]}"
    if entity_type == "RU_PASSPORT":
        digits = re.sub(r"\D", "", raw_value)
        return f"{digits[:2]}** ***{digits[-3:]}"
    if entity_type == "RU_SNILS":
        digits = re.sub(r"\D", "", raw_value)
        return f"{digits[:3]}-***-*** {digits[-2:]}"
    if entity_type == "RU_INN":
        digits = re.sub(r"\D", "", raw_value)
        return f"{digits[:2]}{'*' * (len(digits) - 4)}{digits[-2:]}"
    if entity_type == "EMAIL":
        local, domain = raw_value.split("@", 1)
        prefix = local[0] if local else "*"
        return f"{prefix}***@{domain}"
    if entity_type == "PHONE":
        digits = re.sub(r"\D", "", raw_value)
        lead = "+" if raw_value.strip().startswith("+") else ""
        return f"{lead}{digits[:1]} *** ***-{digits[-4:-2]}-{digits[-2:]}"
    if entity_type == "FULL_NAME":
        parts = raw_value.split()
        return " ".join(f"{part[0]}***" for part in parts if part)
    return "***"


def compute_risk_level(entities: list[PIIEntity]) -> RiskLevel:
    """Derive highest severity risk level from detected PII entities."""
    if not entities:
        return "none"
    severities = {entity.severity for entity in entities}
    for level in ("critical", "high", "medium", "low"):
        if level in severities:
            return level  # type: ignore[return-value]
    return "none"


class PIIRedactor:
    """Bilingual (RU/EN) PII detector with deterministic reversible redaction."""

    def redact(self, text: str) -> RedactionResult:
        """Detect PII entities in text, replace with placeholders, and return mapping."""
        candidates = self._collect_candidates(text)
        selected = self._resolve_overlaps(candidates)

        if not selected:
            return RedactionResult(sanitized_text=text, entities=[], mapping={})

        counters: dict[PIIEntityType, int] = {}
        value_to_placeholder: dict[tuple[PIIEntityType, str], str] = {}
        mapping: dict[str, str] = {}
        entities: list[PIIEntity] = []
        parts: list[str] = []
        cursor = 0

        for cand in selected:
            raw_value = text[cand.start : cand.end]
            key = (cand.entity_type, raw_value)
            if key in value_to_placeholder:
                placeholder = value_to_placeholder[key]
            else:
                count = counters.get(cand.entity_type, 0) + 1
                counters[cand.entity_type] = count
                placeholder = f"<{cand.entity_type}_{count}>"
                value_to_placeholder[key] = placeholder
                mapping[placeholder] = raw_value

            parts.append(text[cursor : cand.start])
            parts.append(placeholder)
            cursor = cand.end

            entities.append(
                PIIEntity(
                    entity_type=cand.entity_type,
                    placeholder=placeholder,
                    masked_preview=_build_masked_preview(cand.entity_type, raw_value),
                    start=cand.start,
                    end=cand.end,
                    severity=cand.severity,
                )
            )

        parts.append(text[cursor:])
        return RedactionResult(
            sanitized_text="".join(parts),
            entities=entities,
            mapping=mapping,
        )

    def unmask(self, text: str, mapping: dict[str, str]) -> str:
        """Restore original PII values from placeholders using single-pass replacement."""
        if not text or not mapping:
            return text
        ordered_keys = sorted(mapping.keys(), key=len, reverse=True)
        pattern = re.compile("|".join(re.escape(key) for key in ordered_keys))
        return pattern.sub(lambda match: mapping[match.group(0)], text)

    def _collect_candidates(self, text: str) -> list[_RawCandidate]:
        candidates: list[_RawCandidate] = []
        self._find_bank_cards(text, candidates)
        self._find_snils(text, candidates)
        self._find_passports(text, candidates)
        self._find_inns(text, candidates)
        self._find_emails(text, candidates)
        self._find_phones(text, candidates)
        self._find_full_names(text, candidates)
        return candidates

    @staticmethod
    def _add(
        candidates: list[_RawCandidate],
        start: int,
        end: int,
        entity_type: PIIEntityType,
    ) -> None:
        candidates.append(
            _RawCandidate(
                start=start,
                end=end,
                entity_type=entity_type,
                severity=ENTITY_SEVERITY[entity_type],
            )
        )

    def _find_bank_cards(self, text: str, candidates: list[_RawCandidate]) -> None:
        for match in _CARD_RE.finditer(text):
            start, end = match.span()
            if start > 0 and text[start - 1] == "+":
                continue
            if luhn_check(match.group(0)):
                self._add(candidates, start, end, "BANK_CARD")

    def _find_snils(self, text: str, candidates: list[_RawCandidate]) -> None:
        seen_spans: set[tuple[int, int]] = set()
        for match in _SNILS_FORMATTED_RE.finditer(text):
            start, end = match.span()
            context_window = text[max(0, start - 40) : start]
            if snils_checksum_valid(match.group(0)) or _SNILS_CONTEXT_RE.search(context_window):
                seen_spans.add((start, end))
                self._add(candidates, start, end, "RU_SNILS")

        for match in _SNILS_RAW_RE.finditer(text):
            start, end = match.span()
            if (start, end) in seen_spans or (start > 0 and text[start - 1] == "+"):
                continue
            context_window = text[max(0, start - 35) : start]
            if _SNILS_CONTEXT_RE.search(context_window):
                self._add(candidates, start, end, "RU_SNILS")

    def _find_passports(self, text: str, candidates: list[_RawCandidate]) -> None:
        seen_spans: set[tuple[int, int]] = set()
        for match in _PASSPORT_SPACED_RE.finditer(text):
            start, end = match.span()
            if start > 0 and text[start - 1] == "+":
                continue
            before_window = text[max(0, start - 40) : start]
            if _NON_PASSPORT_BEFORE_RE.search(before_window):
                continue
            seen_spans.add((start, end))
            self._add(candidates, start, end, "RU_PASSPORT")

        for match in _PASSPORT_RAW_RE.finditer(text):
            start, end = match.span()
            if (start, end) in seen_spans or (start > 0 and text[start - 1] == "+"):
                continue
            before_window = text[max(0, start - 45) : start]
            if _PASSPORT_CONTEXT_RE.search(before_window) and not _NON_PASSPORT_BEFORE_RE.search(
                before_window
            ):
                self._add(candidates, start, end, "RU_PASSPORT")

    def _find_inns(self, text: str, candidates: list[_RawCandidate]) -> None:
        for match in _INN_RE.finditer(text):
            start, end = match.span()
            if start > 0 and text[start - 1] == "+":
                continue
            before_window = text[max(0, start - 40) : start]
            if _INN_CONTEXT_RE.search(before_window):
                self._add(candidates, start, end, "RU_INN")

    def _find_emails(self, text: str, candidates: list[_RawCandidate]) -> None:
        for match in _EMAIL_RE.finditer(text):
            self._add(candidates, match.start(), match.end(), "EMAIL")

    def _find_phones(self, text: str, candidates: list[_RawCandidate]) -> None:
        phone_patterns = (
            _PHONE_PLUS_RE,
            _PHONE_RU_8_FORMATTED_RE,
            _PHONE_RU_8_COMPACT_RE,
            _PHONE_PAREN_RE,
        )
        for pattern in phone_patterns:
            for match in pattern.finditer(text):
                raw = match.group(0)
                digits = re.sub(r"\D", "", raw)
                if not (10 <= len(digits) <= 15):
                    continue
                if raw.startswith(("+7", "8")) and len(digits) != 11:
                    continue
                self._add(candidates, match.start(), match.end(), "PHONE")

    def _find_full_names(self, text: str, candidates: list[_RawCandidate]) -> None:
        # 1. Russian 3-word FIO with patronymic (high confidence even without context)
        for match in _RU_PATRONYMIC_FIO_RE.finditer(text):
            tokens = list(match.groups())
            if _tokens_valid_for_name(tokens):
                self._add(candidates, match.start(), match.end(), "FULL_NAME")

        # 2. Context-anchored Russian & English names
        for match in _RU_CONTEXT_NAME_RE.finditer(text):
            span_text = match.group(1)
            tokens = span_text.split()
            if _tokens_valid_for_name(tokens):
                self._add(candidates, match.start(1), match.end(1), "FULL_NAME")

        for match in _EN_CONTEXT_NAME_RE.finditer(text):
            span_text = match.group(1)
            tokens = span_text.split()
            if _tokens_valid_for_name(tokens):
                self._add(candidates, match.start(1), match.end(1), "FULL_NAME")

        # 3. Dictionary-supported 2-word names (First + Last or RU Last + First)
        for match in _RU_TWO_CAP_WORDS_RE.finditer(text):
            w1, w2 = match.groups()
            if _tokens_valid_for_name([w1, w2]) and (
                _is_ru_first_name(w1) or _is_ru_first_name(w2)
            ):
                self._add(candidates, match.start(), match.end(), "FULL_NAME")

        for match in _EN_TWO_CAP_WORDS_RE.finditer(text):
            w1, w2 = match.groups()
            if _tokens_valid_for_name([w1, w2]) and _is_en_first_name(w1):
                self._add(candidates, match.start(), match.end(), "FULL_NAME")

    @staticmethod
    def _resolve_overlaps(candidates: list[_RawCandidate]) -> list[_RawCandidate]:
        ordered = sorted(
            candidates,
            key=lambda item: (
                ENTITY_PRIORITY[item.entity_type],
                -(item.end - item.start),
                item.start,
            ),
        )
        accepted: list[_RawCandidate] = []
        for cand in ordered:
            if any(not (cand.end <= ext.start or cand.start >= ext.end) for ext in accepted):
                continue
            accepted.append(cand)
        return sorted(accepted, key=lambda item: item.start)
