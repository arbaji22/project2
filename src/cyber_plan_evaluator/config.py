"""Runtime configuration via environment variables and optional ``.env``.

All settings use the ``CPE_`` prefix so they do not collide with unrelated
tools in the same shell. Examples:

    CPE_LLM_PROVIDER=ollama
    CPE_LLM_MODEL=llama3.1
    CPE_LLM_BASE_URL=http://localhost:11434/v1

Defaults keep the LLM stage **off** (``llm_provider="none"``) so a fresh
install can run rules-only evaluation without network or Ollama. Copy
``.env.example`` when you want Stage 2 enabled.

Privacy reminder
----------------
Real cybersecurity plans may be FOIA-exempt / sensitive. Prefer a local
Ollama (or other on-prem OpenAI-compatible) endpoint over cloud APIs when
scoring production submissions.
"""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed settings loaded from env / ``.env`` (prefix ``CPE_``).

    Field names map to env vars by uppercasing and prefixing, e.g.
    ``llm_provider`` ← ``CPE_LLM_PROVIDER``.
    """

    # pydantic-settings: read CPE_* from environment and optional .env file.
    # extra="ignore" so unknown env keys do not crash startup.
    model_config = SettingsConfigDict(
        env_prefix="CPE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Which Stage-2 backend to use:
    #   "none"   — skip LLM entirely (default; safest for CI / offline)
    #   "ollama" — local OpenAI-compatible server (recommended for real plans)
    #   "openai" — cloud or any remote OpenAI-compatible host
    llm_provider: str = "none"

    # Base URL for /chat/completions (no trailing slash required; client strips).
    # Ollama default OpenAI-compat port is 11434.
    llm_base_url: str = "http://localhost:11434/v1"

    # Model id sent in the chat completions payload (must be pulled for Ollama).
    llm_model: str = "llama3.1"

    # Bearer token. Ollama typically ignores this; OpenAI requires a real key.
    llm_api_key: str = "ollama"

    # Per-request HTTP timeout for LLM calls (seconds). Domain loops can be slow.
    llm_timeout_s: float = 120.0

    # Truncate each domain's section text before sending to the model.
    # Keeps prompts under context limits and reduces cost/latency.
    llm_max_section_chars: int = 6000


def get_settings() -> Settings:
    """Factory used by pipeline / LLM code so tests can inject Settings later.

    Returns a fresh ``Settings()`` each call (env is re-read by pydantic).
    """
    return Settings()
