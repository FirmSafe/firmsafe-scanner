"""BYO-LLM provider selection from customer-owned environment variables."""

from __future__ import annotations

import os
from typing import Mapping

from firmsafe.lanes.safe.providers.anthropic import AnthropicProvider
from firmsafe.lanes.safe.providers.base import (
    DEFAULT_TIMEOUT_SEC,
    DEFAULT_TOTAL_TIMEOUT_SEC,
    LLMProvider,
    LLMResponse,
)
from firmsafe.lanes.safe.providers.bedrock_vertex import BedrockProvider, VertexProvider
from firmsafe.lanes.safe.providers.openai_compat import OpenAICompatProvider
from firmsafe.models import PolicyConfigError

_OPENAI_PROVIDERS = frozenset({"openai", "mistral_eu", "mistral", "azure_openai", "openai_compat", "openai_compatible"})
_PROVIDER_ALIASES = {
    "mistral": "mistral_eu",
    "openai_compatible": "openai_compat",
}


def build_provider_from_env(environ: Mapping[str, str] | None = None) -> LLMProvider | None:
    """Build the selected provider, or return None when none is configured."""
    env = os.environ if environ is None else environ
    provider_name = (env.get("FIRMSAFE_LLM_PROVIDER") or "").strip().lower()
    if not provider_name:
        return None
    provider_name = _PROVIDER_ALIASES.get(provider_name, provider_name)
    model = env.get("FIRMSAFE_LLM_MODEL") or ""
    base_url = env.get("FIRMSAFE_LLM_BASE_URL")
    api_key = env.get("FIRMSAFE_LLM_API_KEY")
    timeout_text = env.get("FIRMSAFE_LLM_TIMEOUT_SEC")
    timeout = DEFAULT_TIMEOUT_SEC
    if timeout_text:
        try:
            timeout_number = float(timeout_text)
        except ValueError:
            raise PolicyConfigError("FIRMSAFE_LLM_TIMEOUT_SEC must be a positive number") from None
        from firmsafe.lanes.safe.providers.base import validate_timeout

        timeout = validate_timeout(timeout_number, "FIRMSAFE_LLM_TIMEOUT_SEC", DEFAULT_TIMEOUT_SEC)
    if provider_name in _OPENAI_PROVIDERS:
        normalized = _PROVIDER_ALIASES.get(provider_name, provider_name)
        return OpenAICompatProvider(
            provider=normalized,
            model=model,
            api_key=api_key,
            base_url=base_url,
            timeout_sec=timeout,
            total_timeout_sec=max(timeout, DEFAULT_TOTAL_TIMEOUT_SEC),
            api_version=env.get("FIRMSAFE_LLM_API_VERSION"),
        )
    if provider_name == "anthropic":
        return AnthropicProvider(
            model=model,
            api_key=api_key,
            base_url=base_url,
            timeout_sec=timeout,
            total_timeout_sec=max(timeout, DEFAULT_TOTAL_TIMEOUT_SEC),
        )
    if provider_name == "bedrock":
        return BedrockProvider(model=model, region=env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION"))
    if provider_name == "vertex":
        return VertexProvider(
            model=model,
            project=env.get("FIRMSAFE_LLM_PROJECT") or env.get("GOOGLE_CLOUD_PROJECT"),
            location=env.get("FIRMSAFE_LLM_LOCATION") or env.get("GOOGLE_CLOUD_LOCATION"),
            base_url=base_url,
        )
    raise PolicyConfigError("FIRMSAFE_LLM_PROVIDER is not supported")


provider_from_env = build_provider_from_env
load_provider = build_provider_from_env


__all__ = [
    "AnthropicProvider",
    "BedrockProvider",
    "DEFAULT_TIMEOUT_SEC",
    "DEFAULT_TOTAL_TIMEOUT_SEC",
    "LLMProvider",
    "LLMResponse",
    "OpenAICompatProvider",
    "VertexProvider",
    "build_provider_from_env",
    "load_provider",
    "provider_from_env",
]
