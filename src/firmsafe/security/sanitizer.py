"""Sanitize diff text before it can leave the runner.

Sensitive files are dropped outright. Secret patterns and high-entropy tokens
are replaced with fixed placeholders before any diff text is sent to a
language model. The sanitizer is deterministic and never logs file contents.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from collections import Counter
from typing import Any, Iterable

from firmsafe.vcs.diff_parser import FileDiff, parse_file_patch

DEFAULT_MAX_DIFF_CHARS = 12000
DEFAULT_MAX_FILES = 25
HIGH_ENTROPY_BITS = 4.5
HIGH_ENTROPY_TOKEN_MIN = 24

_PLACEHOLDER = "[REDACTED_SECRET:{}]"

# File names whose diff must never leave the runner.
_SENSITIVE_SUFFIXES: tuple[str, ...] = (
    ".pem",
    ".key",
    ".crt",
    ".p12",
    ".jks",
    ".tfvars",
    ".tfvars.json",
    ".properties",
    ".min.js",
    ".min.css",
)
_SENSITIVE_NAMES: frozenset[str] = frozenset(
    {".npmrc", ".pypirc", ".netrc", ".git-credentials", ".htpasswd"}
)
_LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "uv.lock",
        "Cargo.lock",
        "Gemfile.lock",
        "composer.lock",
        "go.sum",
    }
)
_SECRETS_FILE_RE = re.compile(r".*secrets?.*\.(?:json|ya?ml)$", re.IGNORECASE)

_SPECIFIC_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        _PLACEHOLDER.format("PRIVATE_KEY"),
    ),
    (
        "BASIC_AUTH",
        re.compile(r"(?i)\b(https?://)([^/\s:@]+):([^/\s@]+)@"),
        r"\1" + _PLACEHOLDER.format("BASIC_AUTH") + "@",
    ),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
        _PLACEHOLDER.format("JWT"),
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})\b"),
        _PLACEHOLDER.format("GITHUB_TOKEN"),
    ),
    (
        "GITLAB_TOKEN",
        re.compile(r"\bglpat-[A-Za-z0-9_-]{10,}\b"),
        _PLACEHOLDER.format("GITLAB_TOKEN"),
    ),
    (
        "STRIPE_KEY",
        re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9_]{8,}\b"),
        _PLACEHOLDER.format("STRIPE_KEY"),
    ),
    (
        "LLM_API_KEY",
        re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{10,}\b"),
        _PLACEHOLDER.format("LLM_API_KEY"),
    ),
    (
        "AWS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        _PLACEHOLDER.format("AWS_KEY"),
    ),
    (
        "AWS_SECRET_KEY",
        re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"),
        _PLACEHOLDER.format("AWS_SECRET_KEY"),
    ),
    (
        "GOOGLE_API_KEY",
        re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{20,}(?![A-Za-z0-9_-])"),
        _PLACEHOLDER.format("GOOGLE_API_KEY"),
    ),
    (
        "SLACK_TOKEN",
        re.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"),
        _PLACEHOLDER.format("SLACK_TOKEN"),
    ),
    (
        "AZURE_SAS",
        re.compile(r"(?i)(?<![A-Za-z0-9_])(?:sig|se)=[^&\s\"'<>]+"),
        _PLACEHOLDER.format("AZURE_SAS"),
    ),
)

_HIGH_ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")


@dataclass(frozen=True, slots=True)
class SanitizedDiff:
    path: str
    text: str
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class SanitizeResult:
    files: tuple[SanitizedDiff, ...]
    dropped_files: tuple[str, ...] = ()


def is_sensitive_path(path: str) -> bool:
    """True when a file path must never have its diff leave the runner."""
    if not isinstance(path, str) or not path:
        return True
    parts = [part.lower() for part in path.replace("\\", "/").split("/") if part]
    if not parts:
        return True
    lowered = parts[-1]
    if lowered in _LOCKFILE_NAMES or lowered in _SENSITIVE_NAMES:
        return True
    if lowered.startswith(".env") or lowered.endswith(".env"):
        return True
    if any(lowered.endswith(suffix) for suffix in _SENSITIVE_SUFFIXES):
        return True
    if lowered.startswith(("id_rsa", "id_ed25519", "id_ecdsa")):
        return True
    if any("credential" in part or part == "creds" for part in parts):
        return True
    if _SECRETS_FILE_RE.match(lowered):
        return True
    return False


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _redact_high_entropy_token(match: re.Match[str]) -> str:
    token = match.group(0)
    if shannon_entropy(token) > HIGH_ENTROPY_BITS:
        return _PLACEHOLDER.format("HIGH_ENTROPY")
    return token


def redact_secrets(text: str) -> str:
    """Replace known secret patterns and high-entropy tokens in text."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    result = text
    for _kind, pattern, replacement in _SPECIFIC_SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    result = _HIGH_ENTROPY_TOKEN_RE.sub(_redact_high_entropy_token, result)
    return result


def _annotated_with_content(line: Any, content: str) -> str:
    if line.kind == "no_newline":
        return line.marker + content
    if line.kind == "removed":
        return f"[OLD L{line.old_line}] -{content}"
    marker = "+" if line.kind == "added" else " "
    return f"[L{line.new_line}] {marker}{content}"


def is_private_key_marker(content: str) -> bool:
    return "-----BEGIN" in content and "PRIVATE KEY-----" in content


def is_private_key_end(content: str) -> bool:
    return "-----END" in content and "PRIVATE KEY-----" in content


def sanitize_file_diff(
    file_diff: FileDiff,
    *,
    max_chars: int = DEFAULT_MAX_DIFF_CHARS,
    redact: bool = True,
) -> SanitizedDiff | None:
    """Sanitize one parsed file diff, or return None when it must be dropped."""
    path = file_diff.path
    if file_diff.is_binary or not file_diff.hunks or is_sensitive_path(path):
        return None
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
        raise ValueError("max_chars must be a positive integer")
    lines: list[str] = []
    in_private_key = False
    for hunk in file_diff.hunks:
        for line in hunk.lines:
            content = line.content
            if in_private_key:
                content = _PLACEHOLDER.format("PRIVATE_KEY")
                if is_private_key_end(line.content):
                    in_private_key = False
            elif is_private_key_marker(content):
                content = _PLACEHOLDER.format("PRIVATE_KEY")
                if not is_private_key_end(line.content):
                    in_private_key = True
            elif redact:
                content = redact_secrets(content)
            lines.append(_annotated_with_content(line, content))
    text = "\n".join(lines)
    truncated = len(text) > max_chars
    if truncated:
        text = text[:max_chars]
    return SanitizedDiff(path=path, text=text, truncated=truncated)


def sanitize_patch(
    patch: str,
    *,
    path: str | None = None,
    max_chars: int = DEFAULT_MAX_DIFF_CHARS,
) -> str | None:
    """Sanitize a raw per-file patch string; return None for dropped files."""
    if path is not None and is_sensitive_path(path):
        return None
    file_diff = parse_file_patch(patch, old_path=path, new_path=path)
    sanitized = sanitize_file_diff(file_diff, max_chars=max_chars)
    return None if sanitized is None else sanitized.text


def sanitize_diff(
    diff: str | FileDiff,
    *,
    path: str | None = None,
    max_chars: int = DEFAULT_MAX_DIFF_CHARS,
) -> str | None:
    """Sanitize a unified diff string, a FileDiff, or one per-file patch."""
    if isinstance(diff, FileDiff):
        sanitized = sanitize_file_diff(diff, max_chars=max_chars)
        return None if sanitized is None else sanitized.text
    if not isinstance(diff, str):
        raise TypeError("diff must be text or a FileDiff")
    if diff.startswith("diff --git ") or diff.startswith("--- "):
        from firmsafe.vcs.diff_parser import parse_diff

        parsed = parse_diff(diff)
        if parsed:
            kept = [
                sanitized.text
                for item in parsed
                for sanitized in (sanitize_file_diff(item, max_chars=max_chars),)
                if sanitized is not None
            ]
            if not kept:
                return None
            return "\n".join(kept)
    return sanitize_patch(diff, path=path, max_chars=max_chars)


def _critical_path_priority(file_diff: FileDiff, policy: object | None) -> int:
    if policy is None:
        return 0
    try:
        from firmsafe.policy import assign_module

        rules = getattr(policy, "critical_path_rules", ())
        if rules and assign_module(file_diff.path, rules) is not None:
            return 0
    except Exception:
        pass
    return 1


def prepare_for_llm(
    file_diffs: Iterable[FileDiff],
    *,
    policy: object | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_chars: int = DEFAULT_MAX_DIFF_CHARS,
) -> SanitizeResult:
    """Drop sensitive/binary files, sort by critical code path priority and sanitize."""
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
        raise ValueError("max_files must be a positive integer")
    candidates = sorted(
        (item for item in file_diffs if isinstance(item, FileDiff)),
        key=lambda item: (_critical_path_priority(item, policy), item.path),
    )
    kept: list[SanitizedDiff] = []
    dropped: list[str] = []
    for file_diff in candidates:
        path = file_diff.path
        if file_diff.is_binary or not file_diff.hunks or is_sensitive_path(path):
            dropped.append(path)
            continue
        if len(kept) >= max_files:
            dropped.append(path)
            continue
        sanitized = sanitize_file_diff(file_diff, max_chars=max_chars)
        if sanitized is None:
            dropped.append(path)
        else:
            kept.append(sanitized)
    return SanitizeResult(files=tuple(kept), dropped_files=tuple(dropped))


sanitize_diffs = prepare_for_llm


def sanitize_changed_file(
    path: str,
    patch: str | None,
    *,
    max_chars: int = DEFAULT_MAX_DIFF_CHARS,
) -> SanitizedDiff | None:
    if patch is None or is_sensitive_path(path):
        return None
    return sanitize_file_diff(parse_file_patch(patch, old_path=path, new_path=path), max_chars=max_chars)


__all__ = [
    "DEFAULT_MAX_DIFF_CHARS",
    "DEFAULT_MAX_FILES",
    "HIGH_ENTROPY_BITS",
    "HIGH_ENTROPY_TOKEN_MIN",
    "SanitizedDiff",
    "SanitizeResult",
    "is_sensitive_path",
    "prepare_for_llm",
    "redact_secrets",
    "sanitize_changed_file",
    "sanitize_diff",
    "sanitize_diffs",
    "sanitize_file_diff",
    "sanitize_patch",
    "shannon_entropy",
]
