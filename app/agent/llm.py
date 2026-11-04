"""Vultr Serverless Inference client (OpenAI-compatible) with model auto-selection.

The client is deliberately thin: it sends a system + user message and returns text and token counts.
It has **no tools**. Logging to ``llm_calls`` is done by the caller in the same transaction that stores
the result, so a crash can never leave an unlogged-but-paid-for call or a duplicate.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from typing import Protocol

from app.config import Settings, get_settings

log = logging.getLogger("accessguard.llm")

# Preference order for auto-selection (substring match on the model id, case-insensitive). Strong
# general instruction-following chat models first; reasoning-heavy models last because they add latency.
MODEL_PREFERENCES = [
    "llama-3.3-70b-instruct",
    "llama-3.1-70b-instruct",
    "qwen2.5-72b-instruct",
    "qwen3",
    "kimi-k2-instruct",
    "mistral-large",
    "gpt-oss-120b",
    "mistral-nemo-instruct",
    "llama-3.1-8b-instruct",
    "instruct",
    "chat",
    "deepseek-v3",
    "deepseek-r1",
]
# Never auto-select models whose id suggests they are not general chat models.
EXCLUDED_MARKERS = ("embed", "whisper", "tts", "speech", "vision", "-vl", "flux", "stable-diffusion", "sdxl",
                    "image", "rerank", "guard", "moderation", "coder", "ocr")


class LLMError(Exception):
    """The model could not be reached or returned an unusable response."""


@dataclass
class LLMResponse:
    text: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    latency_ms: int


class LLMClient(Protocol):
    """What the agent needs from a model. Tests supply a fake implementing this."""

    def complete(self, system: str, user: str, *, max_tokens: int = 900) -> LLMResponse: ...


def choose_model(model_ids: list[str]) -> str | None:
    """Pick a chat model from the provider's list using MODEL_PREFERENCES; None if nothing fits."""
    candidates = [m for m in model_ids if not any(x in m.lower() for x in EXCLUDED_MARKERS)]
    for pref in MODEL_PREFERENCES:
        for m in candidates:
            if pref in m.lower():
                return m
    return candidates[0] if candidates else None


class VultrLLM:
    """OpenAI-compatible client pointed at Vultr Serverless Inference."""

    def __init__(self, settings: Settings, http_client: object | None = None):
        from openai import OpenAI

        self.settings = settings
        kwargs = {"http_client": http_client} if http_client is not None else {}
        self._client = OpenAI(base_url=settings.vultr_inference_base_url, api_key=settings.vultr_inference_api_key,
                              timeout=30, max_retries=2, **kwargs)
        self._model: str | None = settings.vultr_model.strip() or None
        self._lock = threading.Lock()

    def model(self) -> str:
        """Configured model, or the auto-selected one (looked up once via GET /models and cached)."""
        with self._lock:
            if self._model:
                return self._model
            try:
                ids = [m.id for m in self._client.models.list().data]
            except Exception as exc:  # noqa: BLE001
                raise LLMError(f"could not list models: {type(exc).__name__}") from exc
            chosen = choose_model(ids)
            if not chosen:
                raise LLMError("no chat-capable model available; set VULTR_MODEL")
            log.info("auto-selected model %s from %d available", chosen, len(ids))
            self._model = chosen
            return chosen

    def complete(self, system: str, user: str, *, max_tokens: int = 900) -> LLMResponse:
        model = self.model()
        started = time.monotonic()
        try:
            resp = self._client.chat.completions.create(
                model=model,
                messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
                temperature=0.2,
                max_tokens=max_tokens,
            )
        except Exception as exc:  # noqa: BLE001 - surface as LLMError, never leak request details
            raise LLMError(f"inference request failed: {type(exc).__name__}") from exc
        latency = int((time.monotonic() - started) * 1000)
        text = (resp.choices[0].message.content or "") if resp.choices else ""
        usage = resp.usage
        return LLMResponse(
            text=text,
            model=getattr(resp, "model", None) or model,
            prompt_tokens=getattr(usage, "prompt_tokens", 0) or 0,
            completion_tokens=getattr(usage, "completion_tokens", 0) or 0,
            latency_ms=latency,
        )


_override: LLMClient | None = None
_override_set = False
_cached: tuple[str, VultrLLM] | None = None
_cache_lock = threading.Lock()


def set_llm_override(client: LLMClient | None, enabled: bool = True) -> None:
    """Tests (and the containment page) inject a fake model here. ``enabled=False`` clears it."""
    global _override, _override_set
    _override = client
    _override_set = enabled


def get_llm(settings: Settings | None = None) -> LLMClient | None:
    """The active model client, or None when no API key is configured (template mode)."""
    if _override_set:
        return _override
    s = settings or get_settings()
    if not s.llm_configured:
        return None
    global _cached
    key = f"{s.vultr_inference_base_url}|{s.vultr_model}|{hash(s.vultr_inference_api_key)}"
    with _cache_lock:
        if _cached is None or _cached[0] != key:
            _cached = (key, VultrLLM(s))
        return _cached[1]
