"""Recorded-response provider tests; no real network is reached."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from firmsafe.lanes.safe.providers import build_provider_from_env, provider_from_env
from firmsafe.lanes.safe.providers.anthropic import AnthropicProvider
from firmsafe.lanes.safe.providers.base import validate_base_url, validate_timeout
from firmsafe.lanes.safe.providers.bedrock_vertex import BedrockProvider, VertexProvider
from firmsafe.lanes.safe.providers.openai_compat import OpenAICompatProvider
from firmsafe.models import LLMProviderError, PolicyConfigError

REPO_ROOT = Path(__file__).resolve().parents[1]
RESPONSES = json.loads(
    (REPO_ROOT / "tests" / "fixtures" / "llm_responses.json").read_text(encoding="utf-8")
)


class FakeResponse:
    def __init__(self, payload: object, url: str) -> None:
        self._body = json.dumps(payload).encode("utf-8")
        self._url = url

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            piece, self._body = self._body, b""
        else:
            piece, self._body = self._body[:size], self._body[size:]
        return piece

    def geturl(self) -> str:
        return self._url

    def close(self) -> None:
        pass


class Recorder:
    def __init__(self, response_payload: object, *, geturl: str | None = None, error: Exception | None = None):
        self.response_payload = response_payload
        self.geturl = geturl
        self.error = error
        self.calls: list[tuple[str, str, dict, object]] = []

    def install(self, monkeypatch: pytest.MonkeyPatch) -> "Recorder":
        def opened(opener, request, data=None, timeout=None):
            headers = {key.lower(): value for key, value in request.header_items()}
            raw = getattr(request, "data", None)
            body = json.loads(raw.decode("utf-8")) if raw else None
            self.calls.append((request.get_method(), request.full_url, headers, body))
            if self.error is not None:
                raise self.error
            return FakeResponse(self.response_payload, self.geturl or request.full_url)

        monkeypatch.setattr(urllib.request.OpenerDirector, "open", opened)
        return self


def test_openai_compat_uses_recorded_response_and_protects_key(monkeypatch):
    recorder = Recorder(RESPONSES["openai"]).install(monkeypatch)
    key = "sk-test-secret-key-123456"
    provider = OpenAICompatProvider(
        provider="openai",
        model="gpt-4.1-mini",
        api_key=key,
        base_url="https://llm.example.test/v1",
    )
    text = provider.complete("system prompt", "user prompt")
    assert json.loads(text)["findings"][0]["control_id"] == "FS-LOG-01"
    assert len(recorder.calls) == 1
    method, url, headers, body = recorder.calls[0]
    assert method == "POST"
    assert url == "https://llm.example.test/v1/chat/completions"
    assert headers["authorization"] == f"Bearer {key}"
    assert body["model"] == "gpt-4.1-mini"
    assert body["messages"][0]["content"] == "system prompt"
    assert key not in repr(provider)
    assert url.find(key) == -1


def test_mistral_eu_provider_from_env_uses_recorded_response(monkeypatch):
    recorder = Recorder(RESPONSES["mistral"]).install(monkeypatch)
    key = "sk-mistral-fixture-key-123"
    provider = provider_from_env(
        {
            "FIRMSAFE_LLM_PROVIDER": "mistral_eu",
            "FIRMSAFE_LLM_MODEL": "mistral-large-latest",
            "FIRMSAFE_LLM_BASE_URL": "https://mistral.example.test/v1",
            "FIRMSAFE_LLM_API_KEY": key,
        }
    )
    assert provider is not None
    text = provider.complete("system", "user")
    payload = json.loads(text)
    assert payload["findings"][0]["control_id"] == "FS-LOG-01"
    assert recorder.calls[0][1] == "https://mistral.example.test/v1/chat/completions"
    assert key not in repr(provider)


def test_anthropic_uses_recorded_response(monkeypatch):
    recorder = Recorder(RESPONSES["anthropic"]).install(monkeypatch)
    key = "sk-ant-fixture-key-123456"
    provider = AnthropicProvider(
        model="claude-sonnet-4-6",
        api_key=key,
        base_url="https://anthropic.example.test",
    )
    text = provider.complete("system prompt", "user prompt")
    assert json.loads(text)["findings"][0]["control_id"] == "FS-LOG-01"
    method, url, headers, body = recorder.calls[0]
    assert method == "POST"
    assert url == "https://anthropic.example.test/v1/messages"
    assert headers["x-api-key"] == key
    assert headers["anthropic-version"]
    assert body["system"] == "system prompt"
    assert body["messages"][0]["content"] == "user prompt"
    assert key not in repr(provider)


def test_provider_errors_and_redirects_never_echo_the_key(monkeypatch):
    key = "sk-secret-error-key-987654"
    error = urllib.error.HTTPError(
        "https://llm.example.test/v1/chat/completions", 401, "Unauthorized", {}, None
    )
    Recorder({}, error=error).install(monkeypatch)
    provider = OpenAICompatProvider(
        provider="openai",
        model="gpt-4.1-mini",
        api_key=key,
        base_url="https://llm.example.test/v1",
    )
    with pytest.raises(LLMProviderError) as caught:
        provider.complete("s", "u")
    assert "HTTP 401" in str(caught.value)
    assert key not in str(caught.value)

    Recorder(
        RESPONSES["openai"], geturl="https://evil.example.test/v1/chat/completions"
    ).install(monkeypatch)
    with pytest.raises(LLMProviderError) as caught:
        provider.complete("s", "u")
    assert "redirect" in str(caught.value).lower()
    assert key not in str(caught.value)


def test_provider_configuration_rejects_bad_urls_and_secrets():
    secret = "super-secret-value"
    with pytest.raises(PolicyConfigError) as caught:
        validate_base_url(
            f"https://user:{secret}@llm.example.test/v1", env_name="FIRMSAFE_LLM_BASE_URL"
        )
    assert secret not in str(caught.value)
    with pytest.raises(PolicyConfigError):
        validate_base_url("https://llm.example.test/v1?x=1", env_name="FIRMSAFE_LLM_BASE_URL")
    with pytest.raises(PolicyConfigError):
        OpenAICompatProvider(
            provider="openai", model="m", api_key="", base_url="https://llm.example.test/v1"
        )
    with pytest.raises(PolicyConfigError) as caught:
        build_provider_from_env(
            {"FIRMSAFE_LLM_PROVIDER": "openai", "FIRMSAFE_LLM_MODEL": "m"}
        )
    assert "FIRMSAFE_LLM_API_KEY" in str(caught.value)
    assert build_provider_from_env({}) is None
    with pytest.raises(PolicyConfigError):
        build_provider_from_env({"FIRMSAFE_LLM_PROVIDER": "unknown"})


def test_non_finite_timeouts_and_vertex_url_parts_are_rejected():
    for value in (float("nan"), float("inf"), float("-inf"), 0, -1):
        with pytest.raises(PolicyConfigError):
            validate_timeout(value, "timeout", 30.0)
    with pytest.raises(PolicyConfigError):
        build_provider_from_env(
            {
                "FIRMSAFE_LLM_PROVIDER": "openai",
                "FIRMSAFE_LLM_MODEL": "m",
                "FIRMSAFE_LLM_API_KEY": "sk-key-1234567890",
                "FIRMSAFE_LLM_TIMEOUT_SEC": "nan",
            }
        )
    with pytest.raises(PolicyConfigError) as caught:
        VertexProvider(
            model="gemini-1.5-pro",
            project="proj",
            base_url="https://vertex.example.test/v1?token=secret",
        )
    assert "secret" not in str(caught.value)
    provider = VertexProvider(model="meta/llama", project="proj", location="eu")
    assert "meta%2Fllama" in provider.endpoint
    assert "?" not in provider.endpoint
    with pytest.raises(PolicyConfigError):
        VertexProvider(model="gemini?x=1", project="proj")


def test_bedrock_and_vertex_apply_their_time_limits(monkeypatch):
    import time
    import types

    calls: dict[str, object] = {}

    class FakeConfig:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

    config_module = types.ModuleType("botocore.config")
    config_module.Config = FakeConfig
    botocore = types.ModuleType("botocore")
    botocore.config = config_module

    class Body:
        def read(self) -> bytes:
            return b'{"content":[{"type":"text","text":"ok"}]}'

    class FakeBedrockClient:
        def invoke_model(self, **kwargs):
            calls["invoke"] = kwargs
            return {"body": Body()}

    boto3 = types.ModuleType("boto3")

    def fake_client(service, **kwargs):
        calls["client"] = (service, kwargs)
        return FakeBedrockClient()

    boto3.client = fake_client
    monkeypatch.setitem(sys.modules, "boto3", boto3)
    monkeypatch.setitem(sys.modules, "botocore", botocore)
    monkeypatch.setitem(sys.modules, "botocore.config", config_module)
    provider = BedrockProvider(
        model="model-id", region="us-east-1", timeout_sec=4.0, total_timeout_sec=8.0
    )
    assert provider.complete("system", "user") == "ok"
    config = calls["client"][1]["config"]
    assert config.kwargs["connect_timeout"] == 4.0
    assert config.kwargs["read_timeout"] == 4.0
    assert config.kwargs["retries"] == {"max_attempts": 1}

    class SlowBedrockClient:
        def invoke_model(self, **kwargs):
            time.sleep(0.2)
            return {"body": Body()}

    boto3.client = lambda service, **kwargs: SlowBedrockClient()
    slow = BedrockProvider(model="model-id", timeout_sec=0.05, total_timeout_sec=0.05)
    with pytest.raises(LLMProviderError):
        slow.complete("system", "user")

    seen: dict[str, object] = {}

    class FakeRequest:
        def __call__(self, *args, **kwargs):
            seen["request"] = (args, kwargs)
            return object()

    requests_module = types.ModuleType("google.auth.transport.requests")
    requests_module.Request = FakeRequest

    class FakeCredentials:
        token = "vertex-token"

        def refresh(self, request):
            request("https://oauth2.example.test/token", method="POST")

    google = types.ModuleType("google")
    auth = types.ModuleType("google.auth")
    transport = types.ModuleType("google.auth.transport")
    auth.default = lambda scopes=None: (FakeCredentials(), "project")
    auth.transport = transport
    transport.requests = requests_module
    google.auth = auth
    monkeypatch.setitem(sys.modules, "google", google)
    monkeypatch.setitem(sys.modules, "google.auth", auth)
    monkeypatch.setitem(sys.modules, "google.auth.transport", transport)
    monkeypatch.setitem(sys.modules, "google.auth.transport.requests", requests_module)
    from firmsafe.lanes.safe.providers import bedrock_vertex

    monkeypatch.setattr(
        bedrock_vertex,
        "post_json",
        lambda *args, **kwargs: {
            "candidates": [{"content": {"parts": [{"text": "ok"}]}}]
        },
    )
    vertex = VertexProvider(
        model="gemini-1.5-pro", project="proj", location="eu", timeout_sec=5.0, total_timeout_sec=9.0
    )
    assert vertex.complete("system", "user") == "ok"
    assert seen["request"][1]["timeout"] == 5.0


def test_optional_vendor_libraries_are_not_imported_at_module_load():
    source = REPO_ROOT / "src" / "firmsafe" / "lanes" / "safe" / "providers" / "bedrock_vertex.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    top_imports: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            top_imports.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            top_imports.add(node.module.split(".")[0])
    assert "boto3" not in top_imports
    assert "google" not in top_imports
    probe = (
        "import builtins\n"
        "real = builtins.__import__\n"
        "def blocked(name, *a, **k):\n"
        "    if name.split('.')[0] in ('boto3', 'google'):\n"
        "        raise ImportError('blocked optional dependency')\n"
        "    return real(name, *a, **k)\n"
        "builtins.__import__ = blocked\n"
        "from firmsafe.lanes.safe.providers.bedrock_vertex import BedrockProvider\n"
        "provider = BedrockProvider(model='model-id')\n"
        "import firmsafe.models as models\n"
        "try:\n"
        "    provider.complete('s', 'u')\n"
        "except models.PolicyConfigError as error:\n"
        "    assert 'boto3' in str(error)\n"
        "    print('ok')\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "ok"
