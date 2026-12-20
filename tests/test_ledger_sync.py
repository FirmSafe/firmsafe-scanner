"""Offline tests for the opt-in verified-receipt ledger sync."""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from firmsafe import cli
from firmsafe.models import ApiBudgetError, PolicyConfigError
from firmsafe.sync import ledger_client
from test_export_v02 import iso, v2_export

ENDPOINT = "https://ledger.example.test/v1/receipts"
TOKEN = "ledger-secret-token-DO-NOT-ECHO"


class FakeResponse:
    def __init__(self, body: bytes, url: str) -> None:
        self._body = body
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


def write_export(tmp_path: Path, payload: object, name: str = "summary.json") -> Path:
    target = tmp_path / name
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def install_fake_ledger(monkeypatch, *, body: bytes = b"ok", landed: str | None = None):
    captured: list[tuple[str, str, dict[str, str], bytes]] = []

    def opened(opener, request, data=None, timeout=None):
        headers = {key.lower(): value for key, value in request.header_items()}
        raw = request.data
        captured.append((request.get_method(), request.full_url, headers, raw))
        return FakeResponse(body, landed or request.full_url)

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", opened)
    return captured


def set_token(monkeypatch, token: str = TOKEN) -> None:
    monkeypatch.setenv("FIRMSAFE_LEDGER_TOKEN", token)
    monkeypatch.delenv("FIRMSAFE_LEDGER_URL", raising=False)


@pytest.mark.parametrize(
    "argv",
    [
        ["sync", "summary.json", "--endpoint", ENDPOINT],
        ["sync", "summary.json", "--endpoint", ENDPOINT, "--push-receipt"],
        ["sync", "summary.json", "--push-receipt"],
    ],
)
def test_sync_attempt_without_required_flags_sends_nothing(tmp_path, monkeypatch, capsys, argv):
    target = write_export(tmp_path, v2_export())
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FIRMSAFE_LEDGER_TOKEN", raising=False)
    monkeypatch.delenv("FIRMSAFE_LEDGER_URL", raising=False)
    captured = install_fake_ledger(monkeypatch)
    code = cli.main(argv)
    assert code == 3
    assert captured == []
    assert target.exists()
    assert TOKEN not in capsys.readouterr().err


def test_sync_failing_export_sends_nothing_and_deletes_export(tmp_path, monkeypatch, capsys):
    payload = v2_export()
    payload["lanes"]["oversight"]["critical_path_modules"][0]["module_path"] = "src/alice@example.com"
    target = write_export(tmp_path, payload)
    monkeypatch.chdir(tmp_path)
    set_token(monkeypatch)
    captured = install_fake_ledger(monkeypatch)
    code = cli.main(["sync", str(target), "--endpoint", ENDPOINT, "--push-receipt"])
    out = capsys.readouterr()
    assert code == 2
    assert captured == []
    assert not target.exists()
    assert "alice@example.com" not in out.out + out.err


def test_sync_posts_only_verified_bytes_and_digest_header(tmp_path, monkeypatch, capsys):
    target = write_export(tmp_path, v2_export())
    raw = target.read_bytes()
    monkeypatch.chdir(tmp_path)
    set_token(monkeypatch)
    captured = install_fake_ledger(monkeypatch)
    code = cli.main(["sync", str(target), "--endpoint", ENDPOINT, "--push-receipt"])
    out = capsys.readouterr()
    assert code == 0, out.err
    assert len(captured) == 1
    method, url, headers, body = captured[0]
    assert method == "POST"
    assert url == ENDPOINT
    assert body == raw
    assert headers["x-firmsafe-sha256"] == hashlib.sha256(raw).hexdigest()
    assert headers["authorization"] == f"Bearer {TOKEN}"
    assert TOKEN not in out.out + out.err
    assert TOKEN not in target.read_text()
    assert target.exists()


def test_check_pr_push_receipt_sends_the_verified_export(tmp_path, monkeypatch, capsys):
    set_token(monkeypatch)
    for name in (
        "FIRMSAFE_LLM_PROVIDER",
        "FIRMSAFE_LLM_MODEL",
        "FIRMSAFE_LLM_BASE_URL",
        "FIRMSAFE_LLM_API_KEY",
        "GITHUB_TOKEN",
        "GITHUB_API_URL",
        "GITHUB_REPOSITORY",
    ):
        monkeypatch.delenv(name, raising=False)
    captured = install_fake_ledger(monkeypatch)
    monkeypatch.chdir(tmp_path)
    fixture = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
    code = cli.main(
        [
            "check-pr",
            "--local-diff",
            str(fixture / "safe_benign.diff"),
            "--policy",
            str(fixture / "cognitive_v2.md"),
            "--lanes",
            "yours",
            "--out-json",
            "summary.json",
            "--out-md",
            "report.md",
            "--push-receipt",
            "--endpoint",
            ENDPOINT,
        ]
    )
    out = capsys.readouterr()
    assert code == 0, out.err
    exported = (tmp_path / "summary.json").read_bytes()
    assert len(captured) == 1
    assert captured[0][3] == exported
    assert captured[0][2]["x-firmsafe-sha256"] == hashlib.sha256(exported).hexdigest()
    assert TOKEN not in out.out + out.err


def test_ledger_http_error_is_fixed_text_without_the_token(tmp_path, monkeypatch, capsys):
    target = write_export(tmp_path, v2_export())
    set_token(monkeypatch)

    def failed(opener, request, data=None, timeout=None):
        raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, None)

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", failed)
    code = cli.main(["sync", str(target), "--endpoint", ENDPOINT, "--push-receipt"])
    out = capsys.readouterr()
    assert code == 4
    assert "HTTP 401" in out.err
    assert TOKEN not in out.out + out.err
    assert target.exists()


def test_ledger_client_refuses_redirects_and_does_not_expose_token(tmp_path, monkeypatch):
    target = write_export(tmp_path, v2_export())
    set_token(monkeypatch)
    captured = install_fake_ledger(monkeypatch, landed="https://evil.example/steal")
    with pytest.raises(ApiBudgetError, match="another host"):
        ledger_client.push_verified_receipt(target, ENDPOINT)
    assert len(captured) == 1
    client = ledger_client.LedgerClient(ENDPOINT)
    assert TOKEN not in repr(client)
    assert any(isinstance(handler, ledger_client.NoRedirect) for handler in client._opener.handlers)
    assert not any(
        type(handler) is urllib.request.HTTPRedirectHandler for handler in client._opener.handlers
    )


@pytest.mark.parametrize(
    "endpoint",
    [
        "ftp://ledger.example.test/x",
        "ledger.example.test/x",
        "https://user:password@ledger.example.test/x",
        "https://ledger.example.test/x?token=abc",
        "https://ledger.example.test/x#frag",
    ],
)
def test_invalid_ledger_endpoints_are_config_errors_without_echo(endpoint):
    with pytest.raises(PolicyConfigError) as caught:
        ledger_client.normalize_endpoint(endpoint)
    assert "user:password" not in str(caught.value) and "token=abc" not in str(caught.value)
    assert "ledger.example.test" not in str(caught.value)


def test_invalid_ledger_token_is_rejected_without_echo(tmp_path, monkeypatch, capsys):
    target = write_export(tmp_path, v2_export())
    monkeypatch.chdir(tmp_path)
    secret = "bad\r\nX-Injected: secret"
    set_token(monkeypatch, secret)
    captured = install_fake_ledger(monkeypatch)
    code = cli.main(["sync", str(target), "--endpoint", ENDPOINT, "--push-receipt"])
    out = capsys.readouterr()
    assert code == 3
    assert captured == []
    assert "secret" not in out.out + out.err and "Injected" not in out.out + out.err
