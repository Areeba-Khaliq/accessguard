"""A scripted stand-in for the Vultr model (tests never touch the network)."""
from __future__ import annotations

import json
from collections.abc import Callable

from app.agent.llm import LLMError, LLMResponse

GOOD_EXPLAIN = {
    "summary": "This account belongs to someone who no longer works here but can still sign in.",
    "business_risk": "A former employee could access production systems and data; auditors will flag this.",
    "recommended_action": "Revoke the account after confirming no automation depends on it.",
    "ticket_title": "Revoke leftover access for a departed employee",
    "ticket_body": "Context: access review finding.\nEvidence: see AccessGuard.\nRequested change: revoke.\n"
                   "Acceptance criteria: account disabled.",
}
GOOD_SUMMARY = {"executive_summary": "The review found several critical risks that need a Security Admin."}


class FakeLLM:
    """Returns valid JSON by default; ``script`` can override replies per call index."""

    def __init__(self, script: Callable[[int, str], str | Exception] | None = None, model: str = "fake-model"):
        self.calls: list[str] = []
        self.script = script
        self.model = model

    def complete(self, system: str, user: str, *, max_tokens: int = 900) -> LLMResponse:
        idx = len(self.calls)
        self.calls.append(user)
        if self.script:
            out = self.script(idx, user)
            if isinstance(out, BaseException):
                raise out
            if out is not None:
                return LLMResponse(out, self.model, 100, 50, 5)
        if "executive summary" in user:
            return LLMResponse(json.dumps(GOOD_SUMMARY), self.model, 300, 80, 5)
        if '"cited_finding_ids"' in user:
            return LLMResponse(json.dumps({"answer": "See findings.", "cited_finding_ids": []}), self.model, 10, 5, 5)
        return LLMResponse(json.dumps(GOOD_EXPLAIN), self.model, 400, 120, 5)


class DownLLM:
    def complete(self, system: str, user: str, *, max_tokens: int = 900) -> LLMResponse:
        raise LLMError("inference request failed: APIConnectionError")
