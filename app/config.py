"""Runtime configuration, read from environment variables (and an optional .env file)."""
from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

VERSION = "1.0.0"
DEFAULT_DEMO_PASSWORD = "AccessGuard-Demo-2026"


class Settings(BaseSettings):
    """All tunables for AccessGuard. Secrets are only ever read from the environment."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore", populate_by_name=True, env_ignore_empty=True)

    vultr_inference_api_key: str = ""
    vultr_inference_base_url: str = "https://api.vultrinference.com/v1"
    vultr_model: str = ""
    secret_key: str = ""
    demo_mode: bool = True
    demo_password: str = ""
    cookie_secure: bool = False
    data_dir: Path = Path("./data")
    minutes_per_manual_finding: int = 12
    max_llm_calls_per_run: int = 120
    max_runs_per_hour: int = 6
    # Pause between workflow steps so the live timeline is watchable in demo mode (seconds).
    step_delay: float | None = Field(default=None, description="None = auto (0.35 in demo mode, else 0)")
    inference_price_per_1m_input: str = ""
    inference_price_per_1m_output: str = ""

    @property
    def effective_step_delay(self) -> float:
        if self.step_delay is not None and self.step_delay >= 0:
            return self.step_delay
        return 0.35 if self.demo_mode else 0.0

    @property
    def effective_demo_password(self) -> str:
        return self.demo_password or DEFAULT_DEMO_PASSWORD

    @property
    def llm_configured(self) -> bool:
        return bool(self.vultr_inference_api_key.strip())

    @property
    def source_db_path(self) -> Path:
        return self.data_dir / "source.db"

    @property
    def app_db_path(self) -> Path:
        return self.data_dir / "app.db"

    @property
    def ground_truth_path(self) -> Path:
        return self.data_dir / "ground_truth.json"

    def session_secret(self) -> str:
        """Return the session signing key, generating and persisting one if none is configured."""
        if self.secret_key:
            return self.secret_key
        self.data_dir.mkdir(parents=True, exist_ok=True)
        path = self.data_dir / ".secret_key"
        if path.exists():
            return path.read_text().strip()
        key = secrets.token_hex(32)
        path.write_text(key)
        path.chmod(0o600)
        return key


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Cached settings accessor. Tests call ``get_settings.cache_clear()`` after changing env vars."""
    return Settings()
