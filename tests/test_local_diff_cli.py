"""Offline --local-diff CLI tests against recorded provider responses."""

from __future__ import annotations

import json
import subprocess
import urllib.request
from pathlib import Path

import pytest

from firmsafe import cli, verify_export as ve

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
V2_POLICY = FIXTURES / "cognitive_v2.md"
SIGNALS_DIFF = FIXTURES / "safe_signals.diff"
BENIGN_DIFF = FIXTURES / "safe_benign.diff"
RESPONSES = json.loads((FIXTURES / "llm_responses.json").read_text(encoding="utf-8"))
RAW_GITHUB_TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"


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


class FakeLLM:
    def __init__(self, payload: object) -> None:
        self.payload = payload
        self.calls: list[tuple[str, str, dict, object]] = []

    def install(self, monkeypatch: pytest.MonkeyPatch) -> "FakeLLM":
        def opened(opener, request, data=None, timeout=None):
            headers = {key.lower(): value for key, value in request.header_items()}
            raw = getattr(request, "data", None)
            body = json.loads(raw.decode("utf-8")) if raw else None
            self.calls.append((request.get_method(), request.full_url, headers, body))
            return FakeResponse(self.payload, request.full_url)

        monkeypatch.setattr(urllib.request.OpenerDirector, "open", opened)
        return self


def set_llm_env(monkeypatch: pytest.MonkeyPatch, provider: str, key: str) -> None:
    for name in (
        "FIRMSAFE_LLM_PROVIDER",
        "FIRMSAFE_LLM_MODEL",
        "FIRMSAFE_LLM_BASE_URL",
        "FIRMSAFE_LLM_API_KEY",
        "GITHUB_TOKEN",
        "GITHUB_API_URL",
        "GITLAB_TOKEN",
        "GITLAB_API_URL",
        "CI_JOB_TOKEN",
        "CI_PROJECT_PATH",
        "GITHUB_REPOSITORY",
    ):
        monkeypatch.delenv(name, raising=False)
    base = "https://anthropic.example.test" if provider == "anthropic" else "https://llm.example.test/v1"
    monkeypatch.setenv("FIRMSAFE_LLM_PROVIDER", provider)
    monkeypatch.setenv("FIRMSAFE_LLM_MODEL", "fixture-model")
    monkeypatch.setenv("FIRMSAFE_LLM_BASE_URL", base)
    monkeypatch.setenv("FIRMSAFE_LLM_API_KEY", key)


def prompt_text(call) -> str:
    _method, _url, _headers, body = call
    if "messages" in body:
        return "\n".join(item["content"] for item in body["messages"])
    return str(body.get("system", "")) + "\n" + str(body.get("messages", [{}])[0].get("content", ""))


@pytest.mark.parametrize(
    "provider, fixture_key",
    [("openai", "openai"), ("mistral_eu", "mistral"), ("anthropic", "anthropic")],
)
def test_local_diff_runs_offline_against_recorded_responses(
    provider, fixture_key, tmp_path, monkeypatch, capsys
):
    key = f"sk-fixture-key-{provider}-123456"
    set_llm_env(monkeypatch, provider, key)
    fake = FakeLLM(RESPONSES[fixture_key]).install(monkeypatch)
    monkeypatch.chdir(tmp_path)
    code = cli.main(
        [
            "check-pr",
            "--local-diff",
            str(SIGNALS_DIFF),
            "--policy",
            str(V2_POLICY),
            "--lanes",
            "safe",
            "--out-json",
            "summary.json",
            "--out-md",
            "report.md",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert len(fake.calls) == 1
    _method, url, headers, _body = fake.calls[0]
    assert key not in url
    if provider == "anthropic":
        assert headers["x-api-key"] == key
    else:
        assert headers["authorization"] == f"Bearer {key}"
    text = prompt_text(fake.calls[0])
    assert RAW_GITHUB_TOKEN not in text
    assert "[REDACTED_SECRET:GITHUB_TOKEN]" in text
    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "FS-LOG-01" in report
    assert "ISO_27001_2022:A.8.15" in report
    assert "Retention was shortened" not in report
    assert "FAKE:CLAUSE" not in report
    summary_text = (tmp_path / "summary.json").read_text(encoding="utf-8")
    assert key not in summary_text + report + captured.out + captured.err
    assert key not in json.dumps(fake.calls[0][3])
    assert ve.verify_file(tmp_path / "summary.json") == 0


def test_local_diff_without_control_signals_makes_no_model_calls(
    tmp_path, monkeypatch, capsys
):
    key = "sk-fixture-key-no-signals-123456"
    set_llm_env(monkeypatch, "openai", key)

    def fail_open(*args, **kwargs):
        raise AssertionError("network/model call was attempted")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", fail_open)
    monkeypatch.chdir(tmp_path)
    code = cli.main(
        [
            "check-pr",
            "--local-diff",
            str(BENIGN_DIFF),
            "--policy",
            str(V2_POLICY),
            "--lanes",
            "safe",
            "--out-json",
            "summary.json",
            "--out-md",
            "report.md",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0, captured.err
    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "NO_CONTROL_SIGNALS" in report
    assert "Model calls made: 0" in report
    assert key not in report + captured.out + captured.err


def test_local_diff_git_timeout_is_a_config_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)

    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(["git", "diff"], 60)

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    code = cli.main(
        [
            "check-pr",
            "--local-diff",
            "HEAD",
            "--policy",
            str(V2_POLICY),
            "--lanes",
            "safe",
            "--out-json",
            "summary.json",
            "--out-md",
            "report.md",
        ]
    )
    captured = capsys.readouterr()
    assert code == 3
    assert "[FIRMSAFE-CONFIG]" in captured.err
    assert "local diff could not be read" in captured.err


def test_local_diff_git_command_places_option_terminator_before_argument(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=b"diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n",
            stderr=b"",
        )

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    result = cli._read_local_diff("HEAD~1..HEAD")
    assert "diff --git" in result
    assert calls
    command = calls[0]
    assert command[:4] == ["git", "diff", "--no-color", "--find-renames"]
    assert command[4] == "--"
    assert command[5] == "HEAD~1..HEAD"


def test_local_diff_can_read_a_git_range(tmp_path, monkeypatch, capsys):
    key = "sk-fixture-key-git-range-123456"
    set_llm_env(monkeypatch, "openai", key)
    fake = FakeLLM(RESPONSES["openai"]).install(monkeypatch)
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True)
    target = repo / "src" / "auth" / "login.py"
    target.parent.mkdir(parents=True)
    target.write_text("def login():\n    return True\n", encoding="utf-8")
    subprocess.run(["git", "add", "src/auth/login.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=repo, check=True)
    target.write_text("def login():\n    retention_days = 30\n    return True\n", encoding="utf-8")
    subprocess.run(["git", "add", "src/auth/login.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "change"], cwd=repo, check=True)
    target.write_text(
        "def login():\n    retention_days = 30\n    verify = False\n    return True\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(repo)
    code = cli.main(
        [
            "check-pr",
            "--local-diff",
            "HEAD",
            "--policy",
            str(V2_POLICY),
            "--lanes",
            "safe",
            "--out-json",
            "summary.json",
            "--out-md",
            "report.md",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert len(fake.calls) == 1
    assert "FS-LOG-01" in (repo / "report.md").read_text(encoding="utf-8")
