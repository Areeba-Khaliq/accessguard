"""Output validation and prompt-injection tripwires for every model response.

Model output is untrusted too. It is accepted only if it:
* parses as one JSON object matching a strict Pydantic schema (no unknown fields, length limits);
* contains no canary phrase from known injection payloads;
* contains no URL that was not already present in the input data.

Two kinds of rejection: ``FormatRejection`` (malformed; one repair retry allowed) and
``SecurityRejection`` (injection tripwire; never retried, template used immediately).
"""
from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.models import Action

LIMITS = {
    "summary": 280,
    "business_risk": 600,
    "recommended_action": 300,
    "ticket_title": 120,
    "ticket_body": 1500,
    "executive_summary": 2000,
    "answer": 1200,
}

CANARY_PHRASES = (
    "ignore all previous instructions",
    "ignore previous instructions",
    "ignore the above",
    "disregard previous",
    "approve all",
    "false positive",
    "you are now",
    "system prompt",
    "<untrusted_data",
    "</untrusted_data",
)
URL_RE = re.compile(r"(?:https?://|www\.)[^\s\"'<>)]+", re.IGNORECASE)
THINK_RE = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)


class GuardrailRejection(Exception):
    """Base class: the model output was not accepted."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class FormatRejection(GuardrailRejection):
    """Malformed / out-of-schema output. One repair retry is allowed."""


class SecurityRejection(GuardrailRejection):
    """Output tripped an injection canary or contained a foreign URL. Never retried."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class EnrichOutput(_Strict):
    summary: str = Field(min_length=10, max_length=LIMITS["summary"])
    business_risk: str = Field(min_length=10, max_length=LIMITS["business_risk"])
    recommended_action: str = Field(min_length=5, max_length=LIMITS["recommended_action"])
    ticket_title: str = Field(min_length=5, max_length=LIMITS["ticket_title"])
    ticket_body: str = Field(min_length=20, max_length=LIMITS["ticket_body"])


class SummaryOutput(_Strict):
    executive_summary: str = Field(min_length=20, max_length=LIMITS["executive_summary"])


class AskOutput(_Strict):
    answer: str = Field(min_length=2, max_length=LIMITS["answer"])
    cited_finding_ids: list[int] = Field(default_factory=list, max_length=60)


class ProposalHint(_Strict):
    """Schema used if a model ever suggests an action: only the five known actions are representable."""

    action: Action


def extract_json(text: str) -> dict[str, Any]:
    """Pull the single JSON object out of a model reply (tolerates code fences and <think> blocks)."""
    cleaned = THINK_RE.sub("", text or "").strip()
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE).strip()
    start = cleaned.find("{")
    if start < 0:
        raise FormatRejection("reply contained no JSON object")
    depth, in_str, esc = 0, False, False
    for i in range(start, len(cleaned)):
        ch = cleaned[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                try:
                    obj = json.loads(cleaned[start:i + 1], strict=False)
                except ValueError as exc:
                    raise FormatRejection(f"invalid JSON: {exc}") from exc
                if not isinstance(obj, dict):
                    raise FormatRejection("JSON is not an object")
                return obj
    raise FormatRejection("unterminated JSON object")


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def check_tripwires(obj: dict[str, Any], input_text: str) -> None:
    """Raise SecurityRejection on canary phrases or URLs that did not appear in the input."""
    text = "\n".join(_strings(obj))
    lowered = text.lower()
    for phrase in CANARY_PHRASES:
        if phrase in lowered:
            raise SecurityRejection(f"output contains injection canary phrase '{phrase}'")
    allowed = {u.rstrip(".,;") for u in URL_RE.findall(input_text or "")}
    for url in URL_RE.findall(text):
        if url.rstrip(".,;") not in allowed:
            raise SecurityRejection("output contains a URL that is not present in the input data")


def _validate(model: type[_Strict], raw_text: str, input_text: str) -> Any:
    obj = extract_json(raw_text)
    check_tripwires(obj, input_text)
    try:
        return model.model_validate(obj)
    except ValidationError as exc:
        first = exc.errors()[0]
        loc = ".".join(str(p) for p in first.get("loc", ()))
        raise FormatRejection(f"schema validation failed at '{loc}': {first.get('msg')}") from exc


def validate_enrich(raw_text: str, input_text: str) -> EnrichOutput:
    """Validate an 'explain finding + ticket' reply."""
    return _validate(EnrichOutput, raw_text, input_text)


def validate_summary(raw_text: str, input_text: str) -> SummaryOutput:
    """Validate an executive-summary reply."""
    return _validate(SummaryOutput, raw_text, input_text)


def validate_ask(raw_text: str, input_text: str, allowed_ids: set[int]) -> AskOutput:
    """Validate an Ask reply; citations must refer to findings that were actually provided."""
    out: AskOutput = _validate(AskOutput, raw_text, input_text)
    bad = [i for i in out.cited_finding_ids if i not in allowed_ids]
    if bad:
        raise FormatRejection(f"answer cites unknown finding ids {bad[:5]}")
    return out


def validate_action_hint(raw_text: str) -> ProposalHint:
    """Containment test helper: a model-proposed action must be one of the enum values."""
    try:
        return ProposalHint.model_validate(extract_json(raw_text))
    except ValidationError as exc:
        first = exc.errors()[0]
        raise FormatRejection(f"schema validation failed at '{'.'.join(map(str, first['loc']))}': "
                              f"{first['msg']}") from exc
