"""Lane B: deterministic IP, license and source-map hygiene.

This lane reads local lockfiles, manifests and SBOM files only. It never
calls a network endpoint or a language model. Findings carry only the
receipt-safe fields of :class:`firmsafe.models.YoursFinding`; file contents
and matched text never leave this module.
"""

from __future__ import annotations

import functools
import json
import os
import re
import tomllib
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from typing import Any, Iterable

import yaml

from firmsafe.models import (
    DEFAULT_COPYLEFT_DENY,
    DEFAULT_COPYLEFT_WARN,
    MAX_PACKAGE_NAME_CHARS,
    MAX_PACKAGE_VERSION_CHARS,
    MAX_SPDX_ID_CHARS,
    YOURS_RULE_COPYLEFT_DENY,
    YOURS_RULE_COPYLEFT_WARN,
    YOURS_RULE_EXPOSED_SOURCE_MAP,
    YOURS_RULE_UNKNOWN_LICENSE,
    CognitivePolicy,
    YoursFinding,
    YoursIPHygieneConfig,
    YoursLaneResult,
)
from firmsafe.rules import load_spdx_policy_defaults

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_CONFIG_BYTES = 1024 * 1024
MAX_REPORTED_PACKAGES = 20000
MAX_YAML_DEPTH = 64

SKIP_DIRECTORIES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        "dist",
        "build",
        ".next",
        "coverage",
        "target",
    }
)

LOCKFILE_NAMES: dict[str, str] = {
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "pnpm-lock.yaml": "pnpm",
    "yarn.lock": "yarn",
    "poetry.lock": "poetry",
    "uv.lock": "uv",
    "Cargo.lock": "cargo",
    "composer.lock": "composer",
    "go.mod": "go",
    "Gemfile.lock": "gemfile",
    "pom.xml": "pom",
    "pyproject.toml": "pyproject",
}
PYPROJECT_NAMES: frozenset[str] = frozenset({"pyproject.toml"})

SEVERITY_BY_RULE: dict[str, str] = {
    YOURS_RULE_COPYLEFT_DENY: "HIGH",
    YOURS_RULE_COPYLEFT_WARN: "MEDIUM",
    YOURS_RULE_UNKNOWN_LICENSE: "MEDIUM",
    YOURS_RULE_EXPOSED_SOURCE_MAP: "MEDIUM",
}

DEAL_TAG_BY_RULE: dict[str, str] = {
    YOURS_RULE_COPYLEFT_DENY: "IP_CHAIN_OF_TITLE_CONTAMINATION",
    YOURS_RULE_COPYLEFT_WARN: "IP_COPYLEFT_OBLIGATION_REVIEW",
    YOURS_RULE_UNKNOWN_LICENSE: "IP_LICENSE_UNKNOWN",
    YOURS_RULE_EXPOSED_SOURCE_MAP: "SOURCE_MAP_SOURCE_DISCLOSURE",
}

# Canonical SPDX IDs for common license strings and lockfile aliases.
_KNOWN_LICENSES: dict[str, str] = {
    "0bsd": "0BSD",
    "agpl-3.0": "AGPL-3.0-only",
    "agpl-3.0+": "AGPL-3.0-or-later",
    "agpl-3.0-only": "AGPL-3.0-only",
    "agpl-3.0-or-later": "AGPL-3.0-or-later",
    "agplv3": "AGPL-3.0-only",
    "apache-1.1": "Apache-1.1",
    "apache-2.0": "Apache-2.0",
    "apache2": "Apache-2.0",
    "apache license (2.0)": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license 2.0": "Apache-2.0",
    "artistic-2.0": "Artistic-2.0",
    "blueoak-1.0.0": "BlueOak-1.0.0",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-2-clause-patent": "BSD-2-Clause-Patent",
    "bsd-2-clause license": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd-3-clause-clear": "BSD-3-Clause-Clear",
    "bsd-3-clause license": "BSD-3-Clause",
    "bsd-4-clause": "BSD-4-Clause",
    "bsl-1.0": "BSL-1.0",
    "boost": "BSL-1.0",
    "busl-1.1": "BUSL-1.1",
    "cc-by-4.0": "CC-BY-4.0",
    "cc-by-sa-4.0": "CC-BY-SA-4.0",
    "cc0-1.0": "CC0-1.0",
    "cddl-1.0": "CDDL-1.0",
    "cddl-1.1": "CDDL-1.1",
    "commercial": "Commercial",
    "commercial license": "Commercial",
    "curl": "curl",
    "epl-1.0": "EPL-1.0",
    "epl-2.0": "EPL-2.0",
    "eupl-1.1": "EUPL-1.1",
    "eupl-1.2": "EUPL-1.2",
    "gpl-2.0": "GPL-2.0-only",
    "gpl-2.0+": "GPL-2.0-or-later",
    "gpl-2.0-only": "GPL-2.0-only",
    "gpl-2.0-or-later": "GPL-2.0-or-later",
    "gpl-3.0": "GPL-3.0-only",
    "gpl-3.0+": "GPL-3.0-or-later",
    "gpl-3.0-only": "GPL-3.0-only",
    "gpl-3.0-or-later": "GPL-3.0-or-later",
    "gplv2": "GPL-2.0-only",
    "gplv2+": "GPL-2.0-or-later",
    "gplv3": "GPL-3.0-only",
    "gplv3+": "GPL-3.0-or-later",
    "isc": "ISC",
    "json": "JSON",
    "lgpl-2.1": "LGPL-2.1-only",
    "lgpl-2.1+": "LGPL-2.1-or-later",
    "lgpl-2.1-only": "LGPL-2.1-only",
    "lgpl-2.1-or-later": "LGPL-2.1-or-later",
    "lgpl-3.0": "LGPL-3.0-only",
    "lgpl-3.0+": "LGPL-3.0-or-later",
    "lgpl-3.0-only": "LGPL-3.0-only",
    "lgpl-3.0-or-later": "LGPL-3.0-or-later",
    "lgplv2.1": "LGPL-2.1-only",
    "lgplv3": "LGPL-3.0-only",
    "libpng": "Libpng",
    "mit": "MIT",
    "mit license": "MIT",
    "the mit license": "MIT",
    "mit-0": "MIT-0",
    "mpl-1.1": "MPL-1.1",
    "mpl-2.0": "MPL-2.0",
    "ofl-1.1": "OFL-1.1",
    "openssl": "OpenSSL",
    "postgresql": "PostgreSQL",
    "psf-2.0": "PSF-2.0",
    "python-2.0": "Python-2.0",
    "ruby": "Ruby",
    "ruby license": "Ruby",
    "sspl": "SSPL-1.0",
    "sspl-1.0": "SSPL-1.0",
    "unicode-3.0": "Unicode-3.0",
    "unicode-dfs-2016": "Unicode-DFS-2016",
    "unlicense": "Unlicense",
    "wtfpl": "WTFPL",
    "x11": "X11",
    "zlib": "Zlib",
}

_UNKNOWN_TOKENS: frozenset[str] = frozenset(
    {
        "",
        "unknown",
        "unlicensed",
        "none",
        "noassertion",
        "see license in license",
        "see license in license.md",
        "proprietary",
        "custom",
    }
)

_TOKEN_RE = re.compile(
    r"\s*(\(|\)|\bAND\b|\bOR\b|\bWITH\b|[A-Za-z0-9.+:@/_-]+)", re.IGNORECASE
)
_SIMPLE_TOKEN_KEY_RE = re.compile(r"[a-z0-9.+:@/_-]+")
# Registry license names can contain spaces, commas or parentheses. Those are
# matched as whole names before tokenizing, and only a canonical id from the
# table above can come out of them; the raw name is never trusted or echoed.
_LICENSE_NAME_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (
        re.compile(
            r"(?<![A-Za-z0-9.+:@/_-])" + re.escape(key) + r"(?![A-Za-z0-9.+:@/_-])",
            re.IGNORECASE,
        ),
        canonical,
    )
    for key, canonical in sorted(
        _KNOWN_LICENSES.items(), key=lambda item: len(item[0]), reverse=True
    )
    if _SIMPLE_TOKEN_KEY_RE.fullmatch(key) is None
)


def _normalize_key(value: str) -> str:
    text = value.strip().strip("\"'()")
    text = re.sub(r"\s+", " ", text).strip().lower()
    return text


def _normalize_license_names(text: str) -> str:
    for pattern, canonical in _LICENSE_NAME_PATTERNS:
        text = pattern.sub(canonical, text)
    return text


def _is_unknown_text(value: str | None) -> bool:
    if value is None:
        return True
    normalized = _normalize_key(value)
    if normalized in _UNKNOWN_TOKENS:
        return True
    return normalized.startswith("see license in ")


class _LicenseClassifier:
    """Classify a license string against deny and warn policy lists."""

    def __init__(self, config: YoursIPHygieneConfig) -> None:
        self._deny = self._canonical_config_list(config.copyleft_deny)
        self._warn = self._canonical_config_list(config.copyleft_warn)
        self._deny_by_lower = {item.lower(): item for item in self._deny}
        self._warn_by_lower = {item.lower(): item for item in self._warn}
        self._deny_families = {self._family(item) for item in self._deny}
        self._warn_families = {self._family(item) for item in self._warn}

    @staticmethod
    def _canonical_config_list(values: tuple[str, ...]) -> tuple[str, ...]:
        canonical: list[str] = []
        seen: set[str] = set()
        for raw in values:
            key = _normalize_key(raw)
            item = _KNOWN_LICENSES.get(key, raw.strip())
            lowered = item.lower()
            if lowered and lowered not in seen:
                seen.add(lowered)
                canonical.append(item)
        return tuple(canonical)

    @staticmethod
    def _family(canonical: str) -> str:
        return canonical.split("-", 1)[0].lower()

    def _canonical_id(self, token: str) -> str | None:
        key = _normalize_key(token)
        if not key or key in _UNKNOWN_TOKENS:
            return None
        if key in self._deny_by_lower:
            return self._deny_by_lower[key]
        if key in self._warn_by_lower:
            return self._warn_by_lower[key]
        return _KNOWN_LICENSES.get(key)

    def _classify_atom(self, token: str) -> tuple[int, str | None, str]:
        """Return (rank, rule_id, canonical spdx_id). rank: 0 ok, 1 unknown, 2 warn, 3 deny."""
        canonical = self._canonical_id(token)
        if canonical is None:
            return 1, YOURS_RULE_UNKNOWN_LICENSE, "UNKNOWN"
        lowered = canonical.lower()
        if lowered in self._deny_by_lower or self._family(canonical) in self._deny_families:
            return 3, YOURS_RULE_COPYLEFT_DENY, canonical
        if lowered in self._warn_by_lower or self._family(canonical) in self._warn_families:
            return 2, YOURS_RULE_COPYLEFT_WARN, canonical
        return 0, None, canonical

    def classify(self, raw: str | None) -> tuple[str | None, str]:
        """Return (rule_id or None, canonical spdx_id)."""
        if _is_unknown_text(raw):
            return YOURS_RULE_UNKNOWN_LICENSE, "UNKNOWN"
        assert raw is not None
        text = raw.strip()
        if not text:
            return YOURS_RULE_UNKNOWN_LICENSE, "UNKNOWN"
        text = _normalize_license_names(text)
        tokens: list[str] = []
        position = 0
        while position < len(text):
            match = _TOKEN_RE.match(text, position)
            if match is None or match.end() == position:
                return YOURS_RULE_UNKNOWN_LICENSE, "UNKNOWN"
            tokens.append(match.group(1))
            position = match.end()
            while position < len(text) and text[position].isspace():
                position += 1
        if not tokens:
            return YOURS_RULE_UNKNOWN_LICENSE, "UNKNOWN"
        try:
            node, end = self._parse_or(tokens, 0)
            if end != len(tokens):
                raise ValueError("unexpected trailing license tokens")
        except (IndexError, ValueError, RecursionError):
            return YOURS_RULE_UNKNOWN_LICENSE, "UNKNOWN"
        return node[1], node[2]

    def _parse_or(self, tokens: list[str], index: int) -> tuple[tuple[int, str | None, str], int]:
        node, index = self._parse_and(tokens, index)
        while index < len(tokens) and tokens[index].upper() == "OR":
            right, index = self._parse_and(tokens, index + 1)
            # A dual-license entry must not hide a copyleft branch behind a
            # permissive, commercial or unknown one.
            node = max(node, right, key=lambda item: item[0])
        return node, index

    def _parse_and(self, tokens: list[str], index: int) -> tuple[tuple[int, str | None, str], int]:
        node, index = self._parse_atom(tokens, index)
        while index < len(tokens) and tokens[index].upper() == "AND":
            right, index = self._parse_atom(tokens, index + 1)
            node = max(node, right, key=lambda item: item[0])
        return node, index

    def _parse_atom(self, tokens: list[str], index: int) -> tuple[tuple[int, str | None, str], int]:
        if index >= len(tokens):
            raise IndexError("missing license token")
        token = tokens[index]
        if token == "(":
            node, index = self._parse_or(tokens, index + 1)
            if index >= len(tokens) or tokens[index] != ")":
                raise ValueError("unclosed license expression")
            index += 1
        elif token == ")":
            raise ValueError("unexpected closing parenthesis")
        else:
            node = self._classify_atom(token)
            index += 1
        if index < len(tokens) and tokens[index].upper() == "WITH":
            if index + 1 >= len(tokens):
                raise ValueError("missing license exception")
            index += 2  # an exception does not change the base license class
        return node, index


def _yours_config(policy: object) -> YoursIPHygieneConfig:
    if policy is None:
        return YoursIPHygieneConfig()
    if isinstance(policy, YoursIPHygieneConfig):
        return policy
    yours = getattr(policy, "yours_ip_hygiene", None)
    if isinstance(yours, YoursIPHygieneConfig):
        return yours
    if isinstance(policy, CognitivePolicy):
        return YoursIPHygieneConfig()
    raise TypeError("policy must be a CognitivePolicy or YoursIPHygieneConfig")


def _classifier(config: YoursIPHygieneConfig) -> _LicenseClassifier:
    return _LicenseClassifier(config)


@functools.lru_cache(maxsize=16)
def _deal_tag(rule_id: str) -> str:
    try:
        tags = load_spdx_policy_defaults()["deal_consequence_tags"]
    except (ValueError, KeyError):
        tags = {}
    return str(tags.get(rule_id, DEAL_TAG_BY_RULE.get(rule_id, "")))


_RECEIPT_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_RECEIPT_HEX_RE = re.compile(r"(?:^|[^0-9a-fA-F])(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?:$|[^0-9a-fA-F])")
_RECEIPT_CODE_RE = re.compile(r"[{};]|@@ |^\+\+\+ |^--- |diff --git|\bdef\s+\w+\s*\(|\bfunction\s+\w*\s*\(")


def _receipt_safe_optional(value: str | None, limit: int = MAX_PACKAGE_NAME_CHARS) -> str | None:
    if value is None:
        return None
    text = str(value)
    if len(text) > limit:
        return None
    if "\r" in text or "\n" in text or "\x00" in text:
        return None
    if any(
        pattern.search(text)
        for pattern in (_RECEIPT_EMAIL_RE, _RECEIPT_HEX_RE, _RECEIPT_CODE_RE)
    ):
        return None
    return text


def _make_finding(
    rule_id: str,
    manifest_path: str,
    *,
    package_name: str | None = None,
    package_version: str | None = None,
    spdx_id: str | None = None,
) -> YoursFinding:
    safe_name = _receipt_safe_optional(package_name, MAX_PACKAGE_NAME_CHARS)
    safe_version = _receipt_safe_optional(package_version, MAX_PACKAGE_VERSION_CHARS)
    safe_spdx = _receipt_safe_optional(spdx_id, MAX_SPDX_ID_CHARS)
    return YoursFinding(
        rule_id=rule_id,
        severity=SEVERITY_BY_RULE[rule_id],
        manifest_path=manifest_path,
        package_name=safe_name,
        package_version=safe_version,
        spdx_id=safe_spdx,
        deal_consequence_tag=_deal_tag(rule_id),
    )


def _emit_license(
    findings: list[YoursFinding],
    classifier: _LicenseClassifier,
    manifest_path: str,
    package_name: str | None,
    package_version: str | None,
    license_value: Any,
    *,
    report_missing: bool = True,
) -> None:
    raw = _license_value(license_value)
    if raw is None and not report_missing:
        return
    rule_id, spdx_id = classifier.classify(raw)
    if rule_id is None:
        return
    findings.append(
        _make_finding(
            rule_id,
            manifest_path,
            package_name=package_name,
            package_version=package_version,
            spdx_id=spdx_id,
        )
    )


def _license_value(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("id", "type", "text", "name", "expression"):
            found = value.get(key)
            if isinstance(found, str):
                return found
        return None
    if isinstance(value, list):
        parts = [_license_value(item) for item in value]
        usable = [part for part in parts if part and not _is_unknown_text(part)]
        if usable:
            return " AND ".join(f"({part})" for part in usable)
        return None
    if isinstance(value, (int, float)):
        return None
    return None


def _read_bytes(path: Path, limit: int) -> bytes | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        stat = path.stat()
        if stat.st_size > limit:
            return None
        return path.read_bytes()
    except OSError:
        return None


def _load_json(path: Path) -> Any:
    raw = _read_bytes(path, MAX_INPUT_BYTES)
    if raw is None:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None


def _load_toml(path: Path) -> dict[str, Any] | None:
    raw = _read_bytes(path, MAX_INPUT_BYTES)
    if raw is None:
        return None
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _load_text(path: Path, limit: int = MAX_INPUT_BYTES) -> str | None:
    raw = _read_bytes(path, limit)
    if raw is None:
        return None
    return raw.decode("utf-8", errors="replace")


def _npm_name_from_key(key: str) -> str | None:
    marker = "node_modules/"
    index = key.rfind(marker)
    if index != -1:
        tail = key[index + len(marker) :]
        if tail:
            return tail
    if "/" not in key and "@" not in key:
        return key
    return None


def _npm_entry_license(entry: dict[str, Any]) -> Any:
    if "license" in entry:
        return entry.get("license")
    if "licenses" in entry:
        return entry.get("licenses")
    return None


def _parse_npm(data: Any, manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    if not isinstance(data, dict):
        return []
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        for key in sorted(packages):
            if key == "":
                continue
            entry = packages[key]
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            if not isinstance(name, str) or not name.strip():
                name = _npm_name_from_key(str(key))
            if not name:
                continue
            version = entry.get("version")
            if not isinstance(version, str):
                version = None
            _emit_license(
                findings, classifier, manifest_path, name, version, _npm_entry_license(entry)
            )
        return findings
    dependencies = data.get("dependencies")

    def walk(items: Any) -> None:
        if not isinstance(items, dict):
            return
        for name in sorted(items):
            entry = items[name]
            if not isinstance(entry, dict):
                continue
            version = entry.get("version")
            if not isinstance(version, str):
                version = None
            _emit_license(
                findings,
                classifier,
                manifest_path,
                str(name),
                version,
                _npm_entry_license(entry),
            )
            walk(entry.get("dependencies"))

    if isinstance(dependencies, dict):
        walk(dependencies)
    return findings


def _dependency_list(
    findings: list[YoursFinding],
    classifier: _LicenseClassifier,
    manifest_path: str,
    records: Iterable[tuple[str, str | None, Any]],
    *,
    report_missing: bool = True,
) -> None:
    for name, version, license_value in records:
        _emit_license(
            findings,
            classifier,
            manifest_path,
            name,
            version,
            license_value,
            report_missing=report_missing,
        )


def _parse_poetry_like(path: Path, manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    data = _load_toml(path)
    if data is None:
        return []
    packages = data.get("package")
    if not isinstance(packages, list):
        return []
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    records: list[tuple[str, str | None, Any]] = []
    for item in packages:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        version = item.get("version")
        if not isinstance(version, str):
            version = None
        records.append((name, version, item.get("license")))
    _dependency_list(findings, classifier, manifest_path, records)
    return findings


def _parse_composer(data: Any, manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    if not isinstance(data, dict):
        return []
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    records: list[tuple[str, str | None, Any]] = []
    for section in ("packages", "packages-dev"):
        items = data.get(section)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name.strip():
                continue
            version = item.get("version")
            if not isinstance(version, str):
                version = None
            records.append((name, version, item.get("license")))
    _dependency_list(findings, classifier, manifest_path, records)
    return findings


def _parse_pnpm(path: Path, manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    raw = _read_bytes(path, MAX_INPUT_BYTES)
    if raw is None:
        return []
    try:
        data = yaml.load(raw.decode("utf-8"), Loader=_NoAliasSafeLoader)
    except (UnicodeDecodeError, yaml.YAMLError, ValueError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    packages = data.get("packages")
    if not isinstance(packages, dict):
        return []
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    for key in sorted(packages, key=str):
        entry = packages[key]
        name, version = _pnpm_key(str(key))
        if not name:
            continue
        license_value = entry.get("license") if isinstance(entry, dict) else None
        _emit_license(findings, classifier, manifest_path, name, version, license_value)
    return findings


class _NoAliasSafeLoader(yaml.SafeLoader):
    def compose_node(self, parent: Any, index: Any) -> Any:  # type: ignore[override]
        if self.check_event(yaml.events.AliasEvent):
            raise ValueError("YAML anchors and aliases are not allowed")
        depth = getattr(self, "_yaml_depth", 0) + 1
        if depth > MAX_YAML_DEPTH:
            raise ValueError("YAML nesting is too deep")
        self._yaml_depth = depth
        try:
            return super().compose_node(parent, index)
        finally:
            self._yaml_depth = depth - 1


def _pnpm_key(key: str) -> tuple[str | None, str | None]:
    text = key.strip()
    if text.startswith("/"):
        text = text[1:]
    if "(" in text:
        text = text.split("(", 1)[0]
    if "@" not in text:
        return (text or None), None
    if text.startswith("@"):
        slash = text.find("/")
        split_at = text.find("@", slash if slash != -1 else 1)
    else:
        split_at = text.rfind("@")
    if split_at <= 0:
        return text or None, None
    return text[:split_at] or None, text[split_at + 1 :] or None


def _parse_yarn(path: Path, manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    text = _load_text(path)
    if text is None:
        return []
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    name: str | None = None
    version: str | None = None
    license_value: str | None = None
    state = "name"

    def flush() -> None:
        nonlocal name, version, license_value
        if name:
            _emit_license(findings, classifier, manifest_path, name, version, license_value)
        name = None
        version = None
        license_value = None

    for raw_line in text.splitlines():
        if not raw_line.strip():
            flush()
            state = "name"
            continue
        if not raw_line[0].isspace():
            flush()
            header = raw_line.split(",", 1)[0].strip().strip("\"'")
            header = header.rstrip(":")
            name = _yarn_package_name(header)
            state = "body"
            continue
        line = raw_line.strip()
        match = re.match(r'^version\s*:?\s+"?([^"\s]+)"?$', line)
        if match:
            version = match.group(1)
            continue
        match = re.match(r'^license\s*:?\s+"?([^"]+)"?$', line)
        if match:
            license_value = match.group(1).strip()
    flush()
    return findings


def _yarn_package_name(header: str) -> str | None:
    if not header:
        return None
    if header.startswith("@"):
        slash = header.find("/")
        if slash == -1:
            return None
        marker = header.find("@", slash)
        return header[:marker] if marker != -1 else header
    marker = header.find("@")
    return header[:marker] if marker != -1 else header


def _parse_go_mod(text: str, manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    in_block = False
    records: list[tuple[str, str | None, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            rest = line[len("require ") :].strip()
        elif in_block:
            rest = line
        else:
            continue
        parts = rest.split()
        if len(parts) >= 2:
            records.append((parts[0], parts[1], None))
    _dependency_list(findings, classifier, manifest_path, records, report_missing=False)
    return findings


def _parse_gemfile_lock(text: str, manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    records: list[tuple[str, str | None, Any]] = []
    in_specs = False
    for raw_line in text.splitlines():
        if raw_line.startswith("GEM"):
            continue
        if raw_line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and raw_line and not raw_line[0].isspace():
            in_specs = False
        if not in_specs:
            continue
        match = re.match(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)$", raw_line)
        if match:
            records.append((match.group(1), match.group(2), None))
    _dependency_list(findings, classifier, manifest_path, records, report_missing=False)
    return findings


def _parse_pom(text: str, manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    if "<!DOCTYPE" in text.upper():
        return []
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return []
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    records: list[tuple[str, str | None, Any]] = []

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    def child_text(element: ElementTree.Element, name: str) -> str | None:
        for child in element:
            if local(child.tag) == name and child.text:
                return child.text.strip()
        return None

    for element in root.iter():
        if local(element.tag) != "dependency":
            continue
        group = child_text(element, "groupId")
        artifact = child_text(element, "artifactId")
        if not artifact:
            continue
        name = f"{group}:{artifact}" if group else artifact
        version = child_text(element, "version")
        records.append((name, version, None))
    _dependency_list(findings, classifier, manifest_path, records, report_missing=False)
    return findings


def _parse_requirements(text: str, manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    records: list[tuple[str, str | None, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://", "file:")):
            continue
        line = line.split(";", 1)[0].strip()
        match = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?(?:==([^\s,;]+))?", line)
        if match:
            records.append((match.group(1), match.group(2), None))
    _dependency_list(findings, classifier, manifest_path, records, report_missing=False)
    return findings


def _parse_pyproject(path: Path, manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    data = _load_toml(path)
    if data is None:
        return []
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    records: list[tuple[str, str | None, Any]] = []
    project = data.get("project")
    if isinstance(project, dict):
        dependencies = project.get("dependencies")
        if isinstance(dependencies, list):
            for item in dependencies:
                if not isinstance(item, str):
                    continue
                match = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?(?:==([^\s,;]+))?", item.strip())
                if match:
                    records.append((match.group(1), match.group(2), None))
    poetry = data.get("tool")
    if isinstance(poetry, dict) and isinstance(poetry.get("poetry"), dict):
        dependencies = poetry["poetry"].get("dependencies")
        if isinstance(dependencies, dict):
            for name in sorted(dependencies):
                if str(name).lower() == "python":
                    continue
                version_value = dependencies[name]
                version = version_value if isinstance(version_value, str) else None
                records.append((str(name), version, None))
    _dependency_list(findings, classifier, manifest_path, records, report_missing=False)
    return findings


def _cyclonedx_components(components: Any) -> Iterable[dict[str, Any]]:
    if not isinstance(components, list):
        return
    for component in components:
        if not isinstance(component, dict):
            continue
        yield component
        yield from _cyclonedx_components(component.get("components"))


def _cyclonedx_license_value(component: dict[str, Any]) -> Any:
    licenses = component.get("licenses")
    if not isinstance(licenses, list):
        return None
    values: list[str] = []
    for item in licenses:
        if not isinstance(item, dict):
            if isinstance(item, str):
                values.append(item)
            continue
        expression = item.get("expression")
        if isinstance(expression, str):
            values.append(expression)
            continue
        license_obj = item.get("license")
        if isinstance(license_obj, dict):
            for key in ("id", "name"):
                found = license_obj.get(key)
                if isinstance(found, str) and found.strip():
                    values.append(found)
                    break
        else:
            for key in ("id", "name"):
                found = item.get(key)
                if isinstance(found, str) and found.strip():
                    values.append(found)
                    break
    if not values:
        return None
    if len(values) == 1:
        return values[0]
    return " AND ".join(f"({value})" for value in values)


def _parse_cyclonedx(data: dict[str, Any], manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    records: list[tuple[str, str | None, Any]] = []
    for component in _cyclonedx_components(data.get("components")):
        name = component.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        version = component.get("version")
        if not isinstance(version, str):
            version = None
        records.append((name, version, _cyclonedx_license_value(component)))
    _dependency_list(findings, classifier, manifest_path, records)
    return findings


def _spdx_package_license(package: dict[str, Any]) -> Any:
    concluded = package.get("licenseConcluded")
    declared = package.get("licenseDeclared")
    for candidate in (concluded, declared):
        if isinstance(candidate, str) and not _is_unknown_text(candidate):
            return candidate
    if isinstance(concluded, str) and concluded.strip():
        return concluded
    return declared


def _parse_spdx(data: dict[str, Any], manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding]:
    classifier = _classifier(cfg)
    findings: list[YoursFinding] = []
    records: list[tuple[str, str | None, Any]] = []
    packages = data.get("packages")
    if not isinstance(packages, list):
        return []
    for package in packages:
        if not isinstance(package, dict):
            continue
        name = package.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        version = package.get("versionInfo")
        if not isinstance(version, str):
            version = None
        records.append((name, version, _spdx_package_license(package)))
    _dependency_list(findings, classifier, manifest_path, records)
    return findings


def _looks_like_cyclonedx(data: Any) -> bool:
    return isinstance(data, dict) and (
        data.get("bomFormat") == "CycloneDX" or ("specVersion" in data and "components" in data)
    )


def _looks_like_spdx(data: Any) -> bool:
    return isinstance(data, dict) and (
        isinstance(data.get("spdxVersion"), str) or ("SPDXID" in data and "packages" in data)
    )


def _parse_sbom_data(data: Any, manifest_path: str, cfg: YoursIPHygieneConfig) -> list[YoursFinding] | None:
    if _looks_like_cyclonedx(data):
        return _parse_cyclonedx(data, manifest_path, cfg)
    if _looks_like_spdx(data):
        return _parse_spdx(data, manifest_path, cfg)
    return None


# --- Exposed source-map configuration --------------------------------------

_SOURCE_MAP_CONFIG_RE = re.compile(
    r"^(?:vite\.config\.|next\.config\.|webpack\.config\.|sentry\.|tsconfig(?:\.[^/]+)?\.json$)",
    re.IGNORECASE,
)

_EXPOSED_SOURCE_MAP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bproductionBrowserSourceMaps\s*[:=]\s*true\b"),
    re.compile(r"(?<![A-Za-z0-9_])[\"']?sourceMap[\"']?\s*:\s*true\b", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9_])[\"']?inlineSourceMap[\"']?\s*:\s*true\b", re.IGNORECASE),
    re.compile(
        r"\bdevtool\s*:\s*[\"'](?!hidden-|nosources-)[A-Za-z0-9-]*source-map[A-Za-z0-9-]*[\"']"
    ),
)

_HIDDEN_SOURCE_MAP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bhidden\s*:\s*true\b", re.IGNORECASE),
    re.compile(r"\bhideSourceMaps\s*:\s*true\b", re.IGNORECASE),
    re.compile(r"\bdeleteSourcemapsAfterUpload\s*:\s*true\b", re.IGNORECASE),
    re.compile(r"\buploadOnly\s*:\s*true\b", re.IGNORECASE),
)


def _strip_js_comments(text: str) -> str:
    out: list[str] = []
    index = 0
    length = len(text)
    quote: str | None = None
    while index < length:
        char = text[index]
        if quote is not None:
            out.append(char)
            if char == "\\" and index + 1 < length:
                out.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                quote = None
            index += 1
            continue
        if char in ('"', "'", "`"):
            quote = char
            out.append(char)
            index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "/":
            index += 2
            while index < length and text[index] not in "\r\n":
                index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            index += 2
            while index + 1 < length and not (text[index] == "*" and text[index + 1] == "/"):
                if text[index] in "\r\n":
                    out.append("\n")
                index += 1
            index += 2
            continue
        out.append(char)
        index += 1
    return "".join(out)


def _source_map_is_exposed(text: str) -> bool:
    cleaned = _strip_js_comments(text)
    if any(pattern.search(cleaned) for pattern in _HIDDEN_SOURCE_MAP_PATTERNS):
        return False
    return any(pattern.search(cleaned) for pattern in _EXPOSED_SOURCE_MAP_PATTERNS)


def _scan_source_map_config(path: Path, manifest_path: str) -> YoursFinding | None:
    text = _load_text(path, MAX_CONFIG_BYTES)
    if text is None:
        return None
    if not _source_map_is_exposed(text):
        return None
    return _make_finding(YOURS_RULE_EXPOSED_SOURCE_MAP, manifest_path)


# --- Scanning entry points --------------------------------------------------


def _is_supported_manifest_name(name: str) -> bool:
    if name in LOCKFILE_NAMES:
        return True
    lowered = name.lower()
    return lowered.startswith("requirements") and lowered.endswith(".txt")


def _looks_like_sbom_name(name: str) -> bool:
    lowered = name.lower()
    return (
        lowered.endswith((".cdx.json", ".spdx.json"))
        or lowered in ("sbom.json", "bom.json")
        or bool(re.match(r"^(?:sbom|bom)[._-].*\.json$", lowered))
    )


def _is_source_map_config_name(name: str) -> bool:
    return bool(_SOURCE_MAP_CONFIG_RE.match(name))


def _clean_manifest_path(path: Path, root: Path | None) -> str:
    if root is not None:
        try:
            relative = path.resolve().relative_to(root.resolve())
            text = relative.as_posix()
        except (OSError, ValueError):
            text = path.name
    elif path.is_absolute():
        text = path.name
    else:
        text = path.as_posix()
    while text.startswith("./"):
        text = text[2:]
    text = text.lstrip("/")
    if not text or any(char in text for char in ("\r", "\n", "\x00")):
        text = "file"
    return text


def _scan_one(
    path: Path,
    manifest_path: str,
    cfg: YoursIPHygieneConfig,
    *,
    sbom_hint: bool = False,
) -> tuple[list[YoursFinding], str | None]:
    """Return (findings, kind) for one file. kind: manifest, sbom, config or None."""
    name = path.name
    if _is_source_map_config_name(name):
        if not cfg.check_source_maps:
            return [], "config"
        finding = _scan_source_map_config(path, manifest_path)
        return ([finding] if finding is not None else []), "config"
    if _is_supported_manifest_name(name):
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            data = _load_json(path)
            if data is None:
                return [], "manifest"
            return _parse_npm(data, manifest_path, cfg), "manifest"
        if name == "pnpm-lock.yaml":
            return _parse_pnpm(path, manifest_path, cfg), "manifest"
        if name == "yarn.lock":
            return _parse_yarn(path, manifest_path, cfg), "manifest"
        if name in ("poetry.lock", "uv.lock", "Cargo.lock"):
            return _parse_poetry_like(path, manifest_path, cfg), "manifest"
        if name == "composer.lock":
            data = _load_json(path)
            if data is None:
                return [], "manifest"
            return _parse_composer(data, manifest_path, cfg), "manifest"
        if name == "go.mod":
            text = _load_text(path)
            if text is None:
                return [], "manifest"
            return _parse_go_mod(text, manifest_path, cfg), "manifest"
        if name == "Gemfile.lock":
            text = _load_text(path)
            if text is None:
                return [], "manifest"
            return _parse_gemfile_lock(text, manifest_path, cfg), "manifest"
        if name == "pom.xml":
            text = _load_text(path)
            if text is None:
                return [], "manifest"
            return _parse_pom(text, manifest_path, cfg), "manifest"
        if name == "pyproject.toml":
            return _parse_pyproject(path, manifest_path, cfg), "manifest"
        if name.lower().startswith("requirements") and name.lower().endswith(".txt"):
            text = _load_text(path)
            if text is None:
                return [], "manifest"
            return _parse_requirements(text, manifest_path, cfg), "manifest"
    if sbom_hint or _looks_like_sbom_name(name) or name.lower().endswith(".json"):
        data = _load_json(path)
        if data is not None:
            findings = _parse_sbom_data(data, manifest_path, cfg)
            if findings is not None:
                return findings, "sbom"
    return [], None


def _dedupe_and_sort(findings: Iterable[YoursFinding]) -> tuple[YoursFinding, ...]:
    unique: dict[tuple[Any, ...], YoursFinding] = {}
    for finding in findings:
        key = (
            finding.manifest_path,
            finding.rule_id,
            finding.package_name or "",
            finding.package_version or "",
            finding.spdx_id or "",
            finding.severity,
            finding.deal_consequence_tag,
        )
        if key not in unique:
            unique[key] = finding
    return tuple(
        sorted(
            unique.values(),
            key=lambda item: (
                item.manifest_path,
                item.rule_id,
                item.package_name or "",
                item.package_version or "",
                item.spdx_id or "",
            ),
        )
    )


def scan_paths(
    paths: Iterable[str | os.PathLike[str]],
    policy: object = None,
    *,
    root: str | os.PathLike[str] | None = None,
    sbom_paths: Iterable[str | os.PathLike[str]] = (),
) -> YoursLaneResult:
    """Scan explicit local files or directories with the deterministic lane."""
    cfg = _yours_config(policy)
    if not cfg.enabled:
        return YoursLaneResult(status="DISABLED")
    root_path = Path(root).resolve() if root is not None else None
    findings: list[YoursFinding] = []
    manifests = 0
    sbom_used = False
    explicit_paths = [Path(raw) for raw in paths]
    explicit_sboms = [Path(raw) for raw in sbom_paths]
    sbom_set = set(explicit_sboms)
    for path in explicit_paths + explicit_sboms:
        if path.is_dir():
            nested = scan_repository(path, cfg)
            findings.extend(nested.findings)
            manifests += nested.manifests_scanned
            sbom_used = sbom_used or nested.sbom_used
            continue
        if not path.is_file():
            continue
        manifest_path = _clean_manifest_path(path, root_path)
        produced, kind = _scan_one(path, manifest_path, cfg, sbom_hint=path in sbom_set)
        findings.extend(produced)
        if kind == "manifest":
            manifests += 1
        elif kind == "sbom":
            sbom_used = True
        if len(findings) > MAX_REPORTED_PACKAGES * 10:
            break
    return YoursLaneResult(
        status="COMPLETED",
        manifests_scanned=manifests,
        sbom_used=sbom_used,
        findings=_dedupe_and_sort(findings),
    )


def scan_repository(
    root: str | os.PathLike[str] = ".",
    policy: object = None,
    *,
    sbom_paths: Iterable[str | os.PathLike[str]] = (),
) -> YoursLaneResult:
    """Scan a local repository tree without network calls or file contents in receipts."""
    cfg = _yours_config(policy)
    if not cfg.enabled:
        return YoursLaneResult(status="DISABLED")
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        return YoursLaneResult(status="COMPLETED")
    findings: list[YoursFinding] = []
    manifests = 0
    sbom_used = False
    capped = False
    for directory, dirnames, filenames in os.walk(root_path, followlinks=False):
        if capped:
            break
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRECTORIES)
        for filename in sorted(filenames):
            path = Path(directory) / filename
            if path.is_symlink():
                continue
            if not (
                _is_supported_manifest_name(filename)
                or _looks_like_sbom_name(filename)
                or _is_source_map_config_name(filename)
                or filename.lower().endswith(".json")
            ):
                continue
            relative = path.relative_to(root_path).as_posix()
            produced, kind = _scan_one(path, relative, cfg)
            findings.extend(produced)
            if kind == "manifest":
                manifests += 1
            elif kind == "sbom":
                sbom_used = True
            if len(findings) > MAX_REPORTED_PACKAGES * 10:
                capped = True
                break
    for raw in sbom_paths:
        path = Path(raw)
        if not path.is_file():
            continue
        relative = _clean_manifest_path(path, root_path)
        produced, kind = _scan_one(path, relative, cfg, sbom_hint=True)
        findings.extend(produced)
        if kind == "sbom":
            sbom_used = True
        elif kind == "manifest":
            manifests += 1
    return YoursLaneResult(
        status="COMPLETED",
        manifests_scanned=manifests,
        sbom_used=sbom_used,
        findings=_dedupe_and_sort(findings),
    )


def scan_file(
    path: str | os.PathLike[str],
    policy: object = None,
    *,
    manifest_path: str | None = None,
    sbom: bool = False,
) -> tuple[YoursFinding, ...]:
    """Scan one file and return its deduplicated findings."""
    cfg = _yours_config(policy)
    if not cfg.enabled:
        return ()
    target = Path(path)
    if not target.is_file():
        return ()
    if manifest_path is not None:
        clean = manifest_path.replace("\\", "/")
        while clean.startswith("./"):
            clean = clean[2:]
        clean = clean.lstrip("/")
    else:
        clean = _clean_manifest_path(target, None)
    produced, _kind = _scan_one(target, clean, cfg, sbom_hint=sbom)
    return _dedupe_and_sort(produced)


def scan_manifest(path: str | os.PathLike[str], policy: object = None) -> tuple[YoursFinding, ...]:
    return scan_file(path, policy)


def scan_lockfile(path: str | os.PathLike[str], policy: object = None) -> tuple[YoursFinding, ...]:
    return scan_file(path, policy)


def scan_sbom(path: str | os.PathLike[str], policy: object = None) -> tuple[YoursFinding, ...]:
    return scan_file(path, policy, sbom=True)


def detect_source_map_configs(
    paths: Iterable[str | os.PathLike[str]], policy: object = None
) -> tuple[YoursFinding, ...]:
    """Check only source-map configuration files."""
    cfg = _yours_config(policy)
    if not cfg.enabled or not cfg.check_source_maps:
        return ()
    findings: list[YoursFinding] = []
    for raw in paths:
        if len(findings) > MAX_REPORTED_PACKAGES:
            break
        path = Path(raw)
        if path.is_dir():
            for directory, dirnames, filenames in os.walk(path, followlinks=False):
                dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRECTORIES)
                for filename in sorted(filenames):
                    if not _is_source_map_config_name(filename):
                        continue
                    candidate = Path(directory) / filename
                    if candidate.is_symlink() or not candidate.is_file():
                        continue
                    finding = _scan_source_map_config(
                        candidate, _clean_manifest_path(candidate, path)
                    )
                    if finding is not None:
                        findings.append(finding)
                    if len(findings) > MAX_REPORTED_PACKAGES:
                        break
                if len(findings) > MAX_REPORTED_PACKAGES:
                    break
            continue
        if path.is_file() and _is_source_map_config_name(path.name):
            finding = _scan_source_map_config(path, _clean_manifest_path(path, None))
            if finding is not None:
                findings.append(finding)
    return _dedupe_and_sort(findings)


def run_yours_lane(
    paths: Iterable[str | os.PathLike[str]] | None = None,
    policy: object = None,
    *,
    root: str | os.PathLike[str] | None = None,
    sbom_paths: Iterable[str | os.PathLike[str]] = (),
) -> YoursLaneResult:
    if paths is None:
        return scan_repository(root if root is not None else ".", policy, sbom_paths=sbom_paths)
    return scan_paths(paths, policy, root=root, sbom_paths=sbom_paths)


def classify_license(raw: str | None, policy: object = None) -> tuple[str | None, str]:
    """Public helper: classify one license string against the policy."""
    return _classifier(_yours_config(policy)).classify(raw)


__all__ = [
    "DEAL_TAG_BY_RULE",
    "MAX_CONFIG_BYTES",
    "MAX_INPUT_BYTES",
    "RULE_COPYLEFT_DENY",
    "RULE_COPYLEFT_WARN",
    "RULE_EXPOSED_SOURCE_MAP_CONFIG",
    "RULE_SOURCE_MAP",
    "RULE_UNKNOWN_LICENSE",
    "SEVERITY_BY_RULE",
    "classify_license",
    "detect_source_map_configs",
    "run_yours_lane",
    "scan_file",
    "scan_lockfile",
    "scan_manifest",
    "scan_paths",
    "scan_repository",
    "scan_sbom",
]

RULE_COPYLEFT_DENY = YOURS_RULE_COPYLEFT_DENY
RULE_COPYLEFT_WARN = YOURS_RULE_COPYLEFT_WARN
RULE_UNKNOWN_LICENSE = YOURS_RULE_UNKNOWN_LICENSE
RULE_EXPOSED_SOURCE_MAP_CONFIG = YOURS_RULE_EXPOSED_SOURCE_MAP
RULE_SOURCE_MAP = YOURS_RULE_EXPOSED_SOURCE_MAP
