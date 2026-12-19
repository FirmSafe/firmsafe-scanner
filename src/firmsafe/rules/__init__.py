"""Policy rule data files shipped with the package.

The YAML files live inside the package so they are present after a wheel
install. The same file is kept under the repository ``rules/`` directory for
auditors reading the checkout; ``spdx_policy_defaults.yaml`` there and here
must stay identical.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

RULES_DIRECTORY_NAME = "rules"
SPDX_POLICY_DEFAULTS_FILE = "spdx_policy_defaults.yaml"
MAX_RULES_BYTES = 256 * 1024
MAX_YAML_DEPTH = 64

_FALLBACK_DEFAULTS: dict[str, Any] = {
    "schema_version": "0.2.0",
    "copyleft_deny": [
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "GPL-2.0-only",
        "SSPL-1.0",
    ],
    "copyleft_warn": [
        "LGPL-3.0-only",
        "MPL-2.0",
        "BUSL-1.1",
    ],
    "deal_consequence_tags": {
        "COPYLEFT_DENY": "IP_CHAIN_OF_TITLE_CONTAMINATION",
        "COPYLEFT_WARN": "IP_COPYLEFT_OBLIGATION_REVIEW",
        "UNKNOWN_LICENSE": "IP_LICENSE_UNKNOWN",
        "EXPOSED_SOURCE_MAP_CONFIG": "SOURCE_MAP_SOURCE_DISCLOSURE",
    },
}


class _NoAliasSafeLoader(yaml.SafeLoader):
    """Safe loader that refuses YAML anchors, aliases and deep nesting."""

    def compose_node(self, parent: Any, index: Any) -> Any:  # type: ignore[override]
        if self.check_event(yaml.events.AliasEvent):
            raise ValueError("YAML anchors and aliases are not allowed in rule files")
        depth = getattr(self, "_yaml_depth", 0) + 1
        if depth > MAX_YAML_DEPTH:
            raise ValueError("YAML nesting is too deep")
        self._yaml_depth = depth
        try:
            return super().compose_node(parent, index)
        finally:
            self._yaml_depth = depth - 1


def _candidate_paths(filename: str = SPDX_POLICY_DEFAULTS_FILE) -> list[Path]:
    package_file = Path(__file__).resolve().with_name(filename)
    paths = [package_file]
    # In a source checkout the canonical rule file also sits under rules/.
    checkout_root = Path(__file__).resolve().parents[3]
    paths.append(checkout_root / RULES_DIRECTORY_NAME / filename)
    return paths


def load_rule_yaml(filename: str, max_bytes: int = MAX_RULES_BYTES) -> dict[str, Any]:
    """Load one packaged rule YAML file with size, alias and depth limits."""
    if not isinstance(filename, str) or not filename or "/" in filename or "\\" in filename:
        raise ValueError("rule file name is invalid")
    last_error = "rule file could not be read"
    for path in _candidate_paths(filename):
        try:
            with path.open("rb") as handle:
                raw = handle.read(max_bytes + 1)
        except OSError:
            continue
        if len(raw) > max_bytes:
            raise ValueError("rule file is larger than 256 KiB")
        try:
            data = yaml.load(raw.decode("utf-8"), Loader=_NoAliasSafeLoader)
        except RecursionError as exc:
            raise ValueError("rule file nesting is too deep") from exc
        except (UnicodeDecodeError, yaml.YAMLError, ValueError) as exc:
            raise ValueError("rule file is not valid YAML") from exc
        if not isinstance(data, dict):
            raise ValueError("rule file must be a mapping")
        return data
    raise ValueError(last_error)


def load_yaml_path(path: str | Path, max_bytes: int = MAX_RULES_BYTES) -> dict[str, Any]:
    """Load one local YAML rule file with the same size, alias and depth limits."""
    target = Path(path)
    try:
        with target.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError as exc:
        raise ValueError("rule file could not be read") from exc
    if len(raw) > max_bytes:
        raise ValueError("rule file is larger than 256 KiB")
    try:
        data = yaml.load(raw.decode("utf-8"), Loader=_NoAliasSafeLoader)
    except RecursionError as exc:
        raise ValueError("rule file nesting is too deep") from exc
    except (UnicodeDecodeError, yaml.YAMLError, ValueError) as exc:
        raise ValueError("rule file is not valid YAML") from exc
    if not isinstance(data, dict):
        raise ValueError("rule file must be a mapping")
    return data


def load_spdx_policy_defaults() -> dict[str, Any]:
    """Load the default copyleft policy from the packaged rule file."""
    for path in _candidate_paths():
        try:
            with path.open("rb") as handle:
                raw = handle.read(MAX_RULES_BYTES + 1)
        except OSError:
            continue
        if len(raw) > MAX_RULES_BYTES:
            raise ValueError("rule file is larger than 256 KiB")
        try:
            data = yaml.load(raw.decode("utf-8"), Loader=_NoAliasSafeLoader)
        except RecursionError as exc:
            raise ValueError("rule file nesting is too deep") from exc
        except (UnicodeDecodeError, yaml.YAMLError, ValueError) as exc:
            raise ValueError("rule file is not valid YAML") from exc
        if not isinstance(data, dict):
            raise ValueError("rule file must be a mapping")
        deny = data.get("copyleft_deny")
        warn = data.get("copyleft_warn")
        tags = data.get("deal_consequence_tags")
        if not isinstance(deny, list) or not all(isinstance(item, str) for item in deny):
            raise ValueError("copyleft_deny must be a list of strings")
        if not isinstance(warn, list) or not all(isinstance(item, str) for item in warn):
            raise ValueError("copyleft_warn must be a list of strings")
        if not isinstance(tags, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in tags.items()
        ):
            raise ValueError("deal_consequence_tags must be a mapping of strings")
        return {
            "schema_version": str(data.get("schema_version", "0.2.0")),
            "copyleft_deny": tuple(deny),
            "copyleft_warn": tuple(warn),
            "deal_consequence_tags": dict(tags),
        }
    return {
        "schema_version": str(_FALLBACK_DEFAULTS["schema_version"]),
        "copyleft_deny": tuple(_FALLBACK_DEFAULTS["copyleft_deny"]),
        "copyleft_warn": tuple(_FALLBACK_DEFAULTS["copyleft_warn"]),
        "deal_consequence_tags": dict(_FALLBACK_DEFAULTS["deal_consequence_tags"]),
    }


__all__ = [
    "RULES_DIRECTORY_NAME",
    "SPDX_POLICY_DEFAULTS_FILE",
    "load_rule_yaml",
    "load_spdx_policy_defaults",
    "load_yaml_path",
]
