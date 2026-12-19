"""OpenAI-compatible chat completions provider (OpenAI, Mistral EU, Azure, local)."""

from __future__ import annotations

import urllib.parse

from firmsafe.lanes.safe.providers.base import (
    DEFAULT_TIMEOUT_SEC,
    DEFAULT_TOTAL_TIMEOUT_SEC,
    USER_AGENT,
    post_json,
    validate_api_key,
    validate_base_url,
    validate_model_name,
    validate_timeout,
)
from firmsafe.models import LLMProviderError, PolicyConfigError

DEFAULT_BASE_URLS: dict[str, str | None] = {
    "openai": "https://api.openai.com/v1",
    "mistral_eu": "https://api.mistral.ai/v1",
    "azure_openai": None,
    "openai_compat": "http://localhost:11434/v1",
}


class OpenAICompatProvider:
    """Chat-completions provider using only the standard library HTTP client."""

    def __init__(
        self,
        *,
        provider: str = "openai",
        model: str,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        total_timeout_sec: float = DEFAULT_TOTAL_TIMEOUT_SEC,
        api_version: str | None = None,
    ) -> None:
        normalized = (provider or "openai").strip().lower()
        if normalized not in DEFAULT_BASE_URLS:
            raise PolicyConfigError("FIRMSAFE_LLM_PROVIDER is not supported")
        self.provider = normalized
        self.model = validate_model_name(model)
        require_key = normalized in ("openai", "mistral_eu", "azure_openai")
        self._api_key = validate_api_key(api_key, required=require_key)
        self._base_url = validate_base_url(
            base_url,
            env_name="FIRMSAFE_LLM_BASE_URL",
            default=DEFAULT_BASE_URLS[normalized],
        )
        self.timeout_sec = validate_timeout(timeout_sec, "timeout_sec", DEFAULT_TIMEOUT_SEC)
        self.total_timeout_sec = validate_timeout(
            total_timeout_sec, "total_timeout_sec", DEFAULT_TOTAL_TIMEOUT_SEC
        )
        self._api_version = (api_version or "2024-06-01").strip()

    def __repr__(self) -> str:
        return f"OpenAICompatProvider(provider={self.provider}, model={self.model}, key=<redacted>)"

    @property
    def endpoint(self) -> str:
        base = self._base_url
        if base.endswith("/chat/completions"):
            url = base
        else:
            url = base + "/chat/completions"
        if self.provider == "azure_openai" and "api-version=" not in url:
            separator = "&" if "?" in url else "?"
            url += f"{separator}api-version={urllib.parse.quote(self._api_version, safe='')}"
        return url

    def _headers(self) -> dict[str, str]:
        headers = {"User-Agent": USER_AGENT}
        if self.provider == "azure_openai":
            if self._api_key:
                headers["api-key"] = self._api_key
        elif self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        if not isinstance(system_prompt, str) or not isinstance(user_prompt, str):
            raise TypeError("prompts must be strings")
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0,
        }
        data = post_json(
            self.endpoint,
            self._headers(),
            payload,
            timeout_sec=self.timeout_sec,
            total_timeout_sec=self.total_timeout_sec,
        )
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise LLMProviderError("LLM endpoint returned an unexpected response shape")
        message = choices[0].get("message")
        if not isinstance(message, dict):
            raise LLMProviderError("LLM endpoint returned an unexpected response shape")
        content = message.get("content")
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            parts = [
                item.get("text")
                for item in content
                if isinstance(item, dict) and isinstance(item.get("text"), str)
            ]
            if parts:
                return "".join(parts)
        raise LLMProviderError("LLM endpoint returned an unexpected response shape")


__all__ = ["DEFAULT_BASE_URLS", "OpenAICompatProvider"]
