"""Runtime settings and secure Gemini configuration loader for SecureScan AI."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from dotenv import load_dotenv

from config.constants import (
    DEFAULT_GEMINI_MODEL,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_CONCURRENT_CHECKS,
    MAX_REDIRECTS,
    MAX_RESPONSE_BYTES,
)

# Load .env if present (never commits secrets)
load_dotenv(override=False)


def _read_secret_or_env(key: str, default: str = "") -> str:
    """Safely read configuration from st.secrets first, then environment variables.

    Never raises if Streamlit secrets file is absent and never logs the secret value.
    """
    try:
        import streamlit as st

        if key in st.secrets:
            val = str(st.secrets[key]).strip()
            if val:
                return val
    except Exception:
        # Streamlit may not be initialized (e.g., unit tests) or secrets.toml may not exist
        pass

    env_val = os.getenv(key, "").strip()
    return env_val if env_val else default


@dataclass
class AppSettings:
    """Application runtime configuration stored in memory/session only."""

    gemini_model: str = field(
        default_factory=lambda: _read_secret_or_env("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)
    )
    request_timeout: float = DEFAULT_TIMEOUT_SECONDS
    max_redirects: int = MAX_REDIRECTS
    max_response_bytes: int = MAX_RESPONSE_BYTES
    max_concurrency: int = MAX_CONCURRENT_CHECKS
    enable_ai: bool = True

    def get_gemini_api_key(self) -> str:
        """Retrieve the Gemini API key dynamically without caching it in serialized state."""
        return _read_secret_or_env("GEMINI_API_KEY", "")

    def is_gemini_configured(self) -> bool:
        """Return True when a non-empty Gemini API key is present."""
        return bool(self.get_gemini_api_key())

    def masked_key_status(self) -> str:
        """Return safe non-sensitive status string for UI display."""
        key = self.get_gemini_api_key()
        if not key:
            return "Not configured (Fallback educational engine active)"
        if len(key) <= 8:
            return "Configured (****)"
        return f"Configured (****{key[-4:]})"
