"""Deterministic pre-egress sanitizer tests on recorded diff fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from firmsafe.security.sanitizer import (
    is_sensitive_path,
    prepare_for_llm,
    redact_secrets,
    sanitize_diff,
    sanitize_file_diff,
    shannon_entropy,
)
from firmsafe.vcs.diff_parser import parse_diff

FIXTURES = Path(__file__).resolve().parent / "fixtures"

SECRETS = [
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
    "glpat-abcdefghijklmnopqrst",
    "sk_live_abcdef1234567890",
    "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signatureabc123",
    "supersecret",
    "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu",
    "plaintext-env-secret-marker",
]


def test_sensitive_paths_are_classified():
    for path in (
        ".env",
        "config/.env.production",
        "deploy/server.pem",
        "keys/api.key",
        "certs/site.crt",
        "certs/client.p12",
        "store/app.jks",
        "ssh/id_rsa",
        "config/credentials.json",
        "config/secrets.yaml",
        "config/secrets-prod.json",
        "config/secrets_aws.yaml",
        "config/secrets.2024.json",
        "web/app.min.js",
        "package-lock.json",
        "poetry.lock",
    ):
        assert is_sensitive_path(path), path
    for path in ("src/auth/login.py", "docs/readme.md", "package.json", "src/config.ts"):
        assert not is_sensitive_path(path), path


def test_every_secret_is_masked_and_sensitive_files_are_dropped():
    file_diffs = parse_diff((FIXTURES / "safe_secrets.diff").read_text(encoding="utf-8"))
    result = prepare_for_llm(file_diffs)
    assert [item.path for item in result.files] == ["src/auth/secrets_test.py"]
    assert set(result.dropped_files) == {
        "config/prod.env",
        "deploy/server.pem",
        "web/app.min.js",
    }
    text = result.files[0].text
    for secret in SECRETS:
        assert secret not in text, secret
    assert "[REDACTED_SECRET:AWS_KEY]" in text
    assert "[REDACTED_SECRET:GITHUB_TOKEN]" in text
    assert "[REDACTED_SECRET:GITLAB_TOKEN]" in text
    assert "[REDACTED_SECRET:STRIPE_KEY]" in text
    assert "[REDACTED_SECRET:LLM_API_KEY]" in text
    assert "[REDACTED_SECRET:JWT]" in text
    assert "[REDACTED_SECRET:BASIC_AUTH]" in text
    assert "[REDACTED_SECRET:HIGH_ENTROPY]" in text
    assert "[REDACTED_SECRET:PRIVATE_KEY]" in text
    # Diff line coordinates remain visible after sanitization.
    assert "[L2] +" in text and "[L3] +" in text


def test_paths_in_creds_folders_and_secret_config_files_are_sensitive():
    for path in (
        "credentials/prod.yaml",
        "creds/app.json",
        "config/creds/readme.md",
        "project/.npmrc",
        "project/.pypirc",
        "infra/prod.tfvars",
        "infra/prod.tfvars.json",
        "config/app.properties",
    ):
        assert is_sensitive_path(path), path


def test_additional_secret_patterns_are_masked_before_entropy():
    aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    google_key = "AIzaSyA1234567890abcdefghijklmnopqrstuv"
    slack_token = "-".join(("xoxb", "1234567890-1", "34567890-abcdefghijklmnop"))
    sas = "https://acct.blob.core.windows.net/c?sv=2022-11-02&se=2030-01-01T00%3A00%3A00Z&sp=r&sig=abc123XYZ%3D"
    assert len(aws_secret) == 40
    text = f"aws={aws_secret} google={google_key} slack={slack_token} url={sas}"
    result = redact_secrets(text)
    for secret in (aws_secret, google_key, slack_token, "2030-01-01", "abc123XYZ"):
        assert secret not in result
    for kind in ("AWS_SECRET_KEY", "GOOGLE_API_KEY", "SLACK_TOKEN", "AZURE_SAS"):
        assert f"[REDACTED_SECRET:{kind}]" in result
    assert "sig=" not in result and "se=" not in result


def test_redact_secrets_handles_plain_text_and_high_entropy():
    token = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    assert shannon_entropy(token) > 4.5
    result = redact_secrets(
        'aws=AKIAIOSFODNN7EXAMPLE token=' + token + " url=https://u:p@example.test/x"
    )
    assert "AKIAIOSFODNN7EXAMPLE" not in result
    assert token not in result
    assert "u:p" not in result
    assert "[REDACTED_SECRET:AWS_KEY]" in result
    assert "[REDACTED_SECRET:HIGH_ENTROPY]" in result
    assert "[REDACTED_SECRET:BASIC_AUTH]" in result


def test_per_file_truncation_is_bounded_and_reports_truncation():
    file_diffs = parse_diff((FIXTURES / "safe_signals.diff").read_text(encoding="utf-8"))
    sanitized = sanitize_file_diff(file_diffs[0], max_chars=80)
    assert sanitized is not None
    assert sanitized.truncated is True
    assert len(sanitized.text) == 80


def test_prepare_for_llm_limits_the_number_of_files():
    file_diffs = parse_diff((FIXTURES / "safe_secrets.diff").read_text(encoding="utf-8"))
    result = prepare_for_llm(file_diffs, max_files=1)
    assert len(result.files) == 1


def test_sanitize_diff_accepts_raw_unified_diff_text():
    text = (FIXTURES / "safe_signals.diff").read_text(encoding="utf-8")
    sanitized = sanitize_diff(text)
    assert sanitized is not None
    assert "ghp_abcdef" not in sanitized
    assert "[REDACTED_SECRET:GITHUB_TOKEN]" in sanitized
    assert sanitize_diff(text, max_chars=20) is not None
    assert len(sanitize_diff(text, max_chars=20)) <= 20
