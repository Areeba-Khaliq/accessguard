#!/usr/bin/env python3
"""Check the Vultr Serverless Inference setup without starting the app.

Usage (on the VM or locally, with .env filled in):
    .venv/bin/python scripts/check_llm.py

Prints the available model ids, the model AccessGuard will use, and one tiny test completion
(latency + token counts). Never prints the API key.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.agent.llm import LLMError, VultrLLM, choose_model  # noqa: E402
from app.config import get_settings  # noqa: E402


def main() -> int:
    s = get_settings()
    if not s.llm_configured:
        print("VULTR_INFERENCE_API_KEY is empty: AccessGuard will run in template-only mode.")
        return 1
    client = VultrLLM(s)
    print(f"Endpoint: {s.vultr_inference_base_url}")
    try:
        ids = [m.id for m in client._client.models.list().data]  # noqa: SLF001 - diagnostic only
        print(f"{len(ids)} models available:")
        for m in ids:
            print(f"  - {m}")
        print(f"Auto-selection would pick: {choose_model(ids)}")
    except Exception as exc:  # noqa: BLE001
        print(f"Could not list models ({type(exc).__name__}). If VULTR_MODEL is set this may still work.")
    try:
        print(f"Using model: {client.model()}")
        resp = client.complete("Reply with a JSON object only.", 'Return {"ok": true}.', max_tokens=20)
    except LLMError as exc:
        print(f"FAILED: {exc}")
        return 2
    print(f"Test completion OK in {resp.latency_ms} ms ({resp.prompt_tokens} prompt + "
          f"{resp.completion_tokens} completion tokens): {resp.text.strip()[:80]!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
