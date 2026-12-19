"""Anthropic Messages API provider using only the standard library."""

from __future__ import annotations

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
from firmsafe.models import LLMProviderError

DEFAULT_BASE_URL = "https://api.anthropic.com"
ANTHROPIC_VERSION = "2023-06-01"


class AnthropicProvider:
    def __init__(
        self,
        *,
        model: str,
        api_key: str | None,
        base_url: str | None = None,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        total_timeout_sec: float = DEFAULT_TOTAL_TIMEOUT_SEC,
        max_tokens: int = 1500,
    ) -> None:
        self.model = validate_model_name(model)
        self._api_key = validate_api_key(api_key, required=True)
        self._base_url = validate_base_url(
            base_url, env_name="FIRMSAFE_LLM_BASE_URL", default=DEFAULT_BASE_URL
        )
        self.timeout_sec = validate_timeout(timeout_sec, "timeout_sec", DEFAULT_TIMEOUT_SEC)
        self.total_timeout_sec = validate_timeout(
            total_timeout_sec, "total_timeout_sec", DEFAULT_TOTAL_TIMEOUT_SEC
        )
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 1:
            raise ValueError("max_tokens must be a positive integer")
        self.max_tokens = max_tokens

    def __repr__(self) -> str:
        return f"AnthropicProvider(model={self.model}, key=<redacted>)"

    @property
    def endpoint(self) -> str:
        base = self._base_url
        if base.endswith("/v1/messages"):
            return base
        if base.endswith("/v1"):
            return base + "/messages"
        return base + "/v1/messages"

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        if not isinstance(system_prompt, str) or not isinstance(user_prompt, str):
            raise TypeError("prompts must be strings")
        payload = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        headers = {
            "User-Agent": USER_AGENT,
            "x-api-key": self._api_key,
            "anthropic-version": ANTHROPIC_VERSION,
        }
        data = post_json(
            self.endpoint,
            headers,
            payload,
            timeout_sec=self.timeout_sec,
            total_timeout_sec=self.total_timeout_sec,
        )
        content = data.get("content")
        if not isinstance(content, list):
            raise LLMProviderError("LLM endpoint returned an unexpected response shape")
        parts = [
            block.get("text")
            for block in content
            if isinstance(block, dict)
            and block.get("type", "text") == "text"
            and isinstance(block.get("text"), str)
        ]
        if not parts:
            raise LLMProviderError("LLM endpoint returned an unexpected response shape")
        return "".join(parts)


__all__ = ["ANTHROPIC_VERSION", "DEFAULT_BASE_URL", "AnthropicProvider"]
