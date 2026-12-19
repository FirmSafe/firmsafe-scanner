"""Shared standard-library HTTP machinery for language-model providers."""

from __future__ import annotations

import http.client
import json
import math
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from time import monotonic
from typing import Any, Protocol, runtime_checkable

from firmsafe.ingest_github import NoRedirect
from firmsafe.models import LLMProviderError, PolicyConfigError

DEFAULT_TIMEOUT_SEC = 30.0
DEFAULT_TOTAL_TIMEOUT_SEC = 60.0
MAX_LLM_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_API_KEY_CHARS = 512
USER_AGENT = "firmsafe/0.2.0"


@dataclass(frozen=True, slots=True)
class LLMResponse:
    text: str
    model: str | None = None


@runtime_checkable
class LLMProvider(Protocol):
    def complete(self, system_prompt: str, user_prompt: str) -> str: ...


def validate_base_url(raw: str | None, *, env_name: str, default: str | None = None) -> str:
    candidate = raw.strip() if isinstance(raw, str) else ""
    if not candidate:
        if default is None:
            raise PolicyConfigError(f"{env_name} is required for this provider")
        candidate = default
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in candidate):
        raise PolicyConfigError(f"{env_name} must be an http(s) base URL")
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise PolicyConfigError(f"{env_name} must be an http(s) base URL")
    if parsed.query or parsed.fragment:
        raise PolicyConfigError(f"{env_name} must be a base URL without a query")
    if parsed.username is not None or parsed.password is not None:
        raise PolicyConfigError(f"{env_name} must not contain credentials")
    if any(char in candidate for char in ("\r", "\n", "\x00")):
        raise PolicyConfigError(f"{env_name} must be an http(s) base URL")
    return candidate.rstrip("/")


def validate_api_key(raw: str | None, *, required: bool = True) -> str:
    key = raw.strip() if isinstance(raw, str) else ""
    if not key:
        if required:
            raise PolicyConfigError("FIRMSAFE_LLM_API_KEY is required for this provider")
        return ""
    if len(key) > MAX_API_KEY_CHARS or not all(33 <= ord(char) < 127 for char in key):
        raise PolicyConfigError("FIRMSAFE_LLM_API_KEY contains invalid characters")
    return key


def validate_model_name(raw: str | None, *, required: bool = True) -> str:
    model = raw.strip() if isinstance(raw, str) else ""
    if not model:
        if required:
            raise PolicyConfigError("FIRMSAFE_LLM_MODEL is required for this provider")
        return ""
    if len(model) > 256 or any(
        char.isspace() or ord(char) < 32 or char in "?#" for char in model
    ):
        raise PolicyConfigError("FIRMSAFE_LLM_MODEL contains invalid characters")
    return model


def validate_timeout(value: Any, name: str, default: float) -> float:
    if value is None:
        return default
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise PolicyConfigError(f"{name} must be a positive number")
    return float(value)


def validate_endpoint(url: str) -> str:
    if not isinstance(url, str) or not url:
        raise PolicyConfigError("LLM endpoint URL is invalid")
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
        raise PolicyConfigError("LLM endpoint URL is invalid")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise PolicyConfigError("LLM endpoint URL is invalid")
    if parsed.username is not None or parsed.password is not None:
        raise PolicyConfigError("LLM endpoint URL is invalid")
    if parsed.fragment:
        raise PolicyConfigError("LLM endpoint URL is invalid")
    return url


def _same_origin(first: str, second: str) -> bool:
    left = urllib.parse.urlsplit(first)
    right = urllib.parse.urlsplit(second)
    return (
        left.scheme.lower() == right.scheme.lower()
        and (left.hostname or "").lower() == (right.hostname or "").lower()
        and left.port == right.port
    )


def post_json(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    *,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    total_timeout_sec: float = DEFAULT_TOTAL_TIMEOUT_SEC,
) -> dict[str, Any]:
    """POST JSON to one endpoint with redirects refused and bounded reads."""
    endpoint = validate_endpoint(url)
    timeout = validate_timeout(timeout_sec, "timeout_sec", DEFAULT_TIMEOUT_SEC)
    total_limit = validate_timeout(total_timeout_sec, "total_timeout_sec", DEFAULT_TOTAL_TIMEOUT_SEC)
    body = json.dumps(payload).encode("utf-8")
    request_headers = {"Content-Type": "application/json", "Accept": "application/json"}
    request_headers.update(headers)
    request = urllib.request.Request(endpoint, data=body, headers=request_headers, method="POST")
    opener = urllib.request.build_opener(NoRedirect())
    started = monotonic()
    try:
        response = opener.open(request, timeout=min(timeout, total_limit))
    except urllib.error.HTTPError as error:
        code = error.code
        error.close()
        if code in (301, 302, 303, 307, 308):
            raise LLMProviderError("LLM endpoint redirect was refused") from None
        raise LLMProviderError(f"LLM endpoint returned HTTP {code}") from None
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException):
        raise LLMProviderError("LLM endpoint could not be reached") from None
    try:
        geturl = getattr(response, "geturl", None)
        final_url = geturl() if callable(geturl) else endpoint
        if not isinstance(final_url, str) or not _same_origin(endpoint, final_url):
            raise LLMProviderError("LLM endpoint redirected to another host")
        chunks: list[bytes] = []
        total = 0
        while True:
            if monotonic() - started > total_limit:
                raise LLMProviderError("LLM endpoint response did not arrive in time")
            chunk = response.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_LLM_RESPONSE_BYTES:
                raise LLMProviderError("LLM endpoint response was too large")
            chunks.append(chunk)
    except LLMProviderError:
        raise
    except (OSError, ValueError, http.client.HTTPException):
        raise LLMProviderError("LLM endpoint response could not be read") from None
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            close()
    raw = b"".join(chunks)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise LLMProviderError("LLM endpoint returned unreadable JSON") from None
    if not isinstance(data, dict):
        raise LLMProviderError("LLM endpoint returned an unexpected response shape")
    return data


__all__ = [
    "DEFAULT_TIMEOUT_SEC",
    "DEFAULT_TOTAL_TIMEOUT_SEC",
    "LLMProvider",
    "LLMResponse",
    "MAX_LLM_RESPONSE_BYTES",
    "USER_AGENT",
    "post_json",
    "validate_api_key",
    "validate_base_url",
    "validate_endpoint",
    "validate_model_name",
    "validate_timeout",
]
