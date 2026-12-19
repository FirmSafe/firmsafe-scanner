"""Optional AWS Bedrock and Google Vertex AI adapters.

Neither vendor library is imported when this module loads. The chosen
provider imports its vendor package only when a completion is requested, so
the base install keeps its standard-library-only runtime dependencies.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
from typing import Any

import urllib.parse

from firmsafe.lanes.safe.providers.base import (
    DEFAULT_TIMEOUT_SEC,
    DEFAULT_TOTAL_TIMEOUT_SEC,
    post_json,
    validate_base_url,
    validate_model_name,
    validate_timeout,
)
from firmsafe.models import LLMProviderError, PolicyConfigError


def _run_with_total_timeout(function, timeout_sec: float):
    """Run a provider SDK call in a worker bounded by the total time limit."""
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = executor.submit(function)
    try:
        return future.result(timeout=timeout_sec)
    except concurrent.futures.TimeoutError:
        future.cancel()
        raise LLMProviderError("LLM endpoint request failed") from None
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


class BedrockProvider:
    def __init__(
        self,
        *,
        model: str,
        region: str | None = None,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        total_timeout_sec: float = DEFAULT_TOTAL_TIMEOUT_SEC,
    ) -> None:
        self.model = validate_model_name(model)
        self.region = (region or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1").strip()
        self.timeout_sec = validate_timeout(timeout_sec, "timeout_sec", DEFAULT_TIMEOUT_SEC)
        self.total_timeout_sec = validate_timeout(
            total_timeout_sec, "total_timeout_sec", DEFAULT_TOTAL_TIMEOUT_SEC
        )

    def __repr__(self) -> str:
        return f"BedrockProvider(model={self.model}, region={self.region})"

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        try:
            import boto3  # type: ignore
        except ImportError:
            raise PolicyConfigError(
                "AWS Bedrock support requires the optional boto3 package"
            ) from None
        try:
            from botocore.config import Config  # type: ignore
        except ImportError:
            Config = None  # type: ignore[assignment]

        def call() -> dict[str, Any]:
            client_kwargs: dict[str, Any] = {"region_name": self.region}
            if Config is not None:
                per_call_timeout = min(self.timeout_sec, self.total_timeout_sec)
                client_kwargs["config"] = Config(
                    connect_timeout=per_call_timeout,
                    read_timeout=per_call_timeout,
                    retries={"max_attempts": 1},
                )
            client = boto3.client("bedrock-runtime", **client_kwargs)
            body = json.dumps(
                {
                    "anthropic_version": "bedrock-2023-05-31",
                    "max_tokens": 1500,
                    "system": system_prompt,
                    "messages": [{"role": "user", "content": user_prompt}],
                }
            ).encode("utf-8")
            response = client.invoke_model(
                modelId=self.model,
                body=body,
                contentType="application/json",
                accept="application/json",
            )
            raw = response["body"].read()
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("unexpected response")
            return parsed

        try:
            data = _run_with_total_timeout(call, self.total_timeout_sec)
        except LLMProviderError:
            raise
        except Exception:
            raise LLMProviderError("LLM endpoint request failed") from None
        if isinstance(data, dict):
            content = data.get("content")
            if isinstance(content, list):
                parts = [
                    block.get("text")
                    for block in content
                    if isinstance(block, dict) and isinstance(block.get("text"), str)
                ]
                if parts:
                    return "".join(parts)
            text = data.get("completion") or data.get("outputText")
            if isinstance(text, str):
                return text
        raise LLMProviderError("LLM endpoint returned an unexpected response shape")


class VertexProvider:
    def __init__(
        self,
        *,
        model: str,
        project: str | None = None,
        location: str | None = None,
        base_url: str | None = None,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        total_timeout_sec: float = DEFAULT_TOTAL_TIMEOUT_SEC,
    ) -> None:
        self.model = validate_model_name(model)
        self.project = (
            project or os.environ.get("FIRMSAFE_LLM_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT") or ""
        ).strip()
        self.location = (
            location or os.environ.get("FIRMSAFE_LLM_LOCATION") or os.environ.get("GOOGLE_CLOUD_LOCATION") or "us-central1"
        ).strip()
        for value, name in ((self.project, "FIRMSAFE_LLM_PROJECT"), (self.location, "FIRMSAFE_LLM_LOCATION")):
            if value and (
                len(value) > 128
                or any(char.isspace() or ord(char) < 32 or char in "/?#%\\" for char in value)
            ):
                raise PolicyConfigError(f"{name} contains invalid characters")
        self.base_url = (
            validate_base_url(base_url, env_name="FIRMSAFE_LLM_BASE_URL")
            if isinstance(base_url, str) and base_url.strip()
            else None
        )
        self.timeout_sec = validate_timeout(timeout_sec, "timeout_sec", DEFAULT_TIMEOUT_SEC)
        self.total_timeout_sec = validate_timeout(
            total_timeout_sec, "total_timeout_sec", DEFAULT_TOTAL_TIMEOUT_SEC
        )

    def __repr__(self) -> str:
        return f"VertexProvider(model={self.model}, location={self.location})"

    @property
    def endpoint(self) -> str:
        if self.base_url:
            return self.base_url.rstrip("/")
        if not self.project:
            raise PolicyConfigError("FIRMSAFE_LLM_PROJECT is required for the Vertex provider")
        quoted_model = urllib.parse.quote(self.model, safe="")
        return (
            f"https://{self.location}-aiplatform.googleapis.com/v1/projects/"
            f"{self.project}/locations/{self.location}/publishers/google/models/"
            f"{quoted_model}:generateContent"
        )

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        try:
            import google.auth  # type: ignore
            from google.auth.transport.requests import Request  # type: ignore
        except ImportError:
            raise PolicyConfigError(
                "Google Vertex AI support requires the optional google-auth package"
            ) from None

        class TimedRequest:
            def __init__(self, base_request: Any, timeout_sec: float) -> None:
                self._base_request = base_request
                self._timeout_sec = timeout_sec

            def __call__(self, *args: Any, **kwargs: Any) -> Any:
                kwargs.setdefault("timeout", self._timeout_sec)
                return self._base_request(*args, **kwargs)

        def fetch_token() -> str:
            credentials, _project = google.auth.default(
                scopes=["https://www.googleapis.com/auth/cloud-platform"]
            )
            per_call_timeout = min(self.timeout_sec, self.total_timeout_sec)
            credentials.refresh(TimedRequest(Request(), per_call_timeout))
            token = credentials.token
            if not isinstance(token, str) or not token:
                raise ValueError("missing token")
            return token

        try:
            token = _run_with_total_timeout(fetch_token, self.total_timeout_sec)
        except LLMProviderError:
            raise
        except Exception:
            raise LLMProviderError("LLM endpoint could not be reached") from None
        if not isinstance(token, str) or not token:
            raise LLMProviderError("LLM endpoint could not be reached")
        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": 0},
        }
        data = post_json(
            self.endpoint,
            {"Authorization": f"Bearer {token}"},
            payload,
            timeout_sec=self.timeout_sec,
            total_timeout_sec=self.total_timeout_sec,
        )
        candidates = data.get("candidates")
        if isinstance(candidates, list) and candidates and isinstance(candidates[0], dict):
            content = candidates[0].get("content")
            if isinstance(content, dict):
                parts = content.get("parts")
                if isinstance(parts, list):
                    texts = [
                        part.get("text")
                        for part in parts
                        if isinstance(part, dict) and isinstance(part.get("text"), str)
                    ]
                    if texts:
                        return "".join(texts)
        raise LLMProviderError("LLM endpoint returned an unexpected response shape")


__all__ = ["BedrockProvider", "VertexProvider"]
