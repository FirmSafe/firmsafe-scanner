"""Stage C1 deterministic triage: select changed files worth an LLM call."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from firmsafe.lanes.safe.catalog import ControlCatalog, load_catalog
from firmsafe.models import SafeComplianceConfig
from firmsafe.security.sanitizer import is_sensitive_path
from firmsafe.vcs.diff_parser import FileDiff, parse_diff

CRITICAL_PATH_RE = re.compile(
    r"(?:^|/)(?:[^/]*(?:auth|billing|payment|payments|ledger|migration|migrations|"
    r"crypto|security|infra|terraform|iam|privacy)[^/]*)(?:/|$)"
    r"|(?:^|/)\.github/workflows/"
    r"|(?:^|/)\.gitlab-ci\.ya?ml$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class TriageFile:
    path: str
    module_path: str
    matched_controls: tuple[str, ...]
    file_diff: FileDiff


@dataclass(frozen=True, slots=True)
class TriageResult:
    files: tuple[TriageFile, ...]
    files_triaged: int
    dropped_sensitive: tuple[str, ...] = ()


def _safe_config(policy: object | None) -> SafeComplianceConfig:
    config = getattr(policy, "safe_compliance", None)
    if isinstance(config, SafeComplianceConfig):
        return config
    return SafeComplianceConfig()


def _policy_rules(policy: object | None) -> tuple[object, ...]:
    rules = getattr(policy, "critical_path_rules", ())
    return tuple(rules) if isinstance(rules, tuple) else ()


def _policy_exclusions(policy: object | None) -> tuple[str, ...]:
    exclusions = getattr(policy, "exclusions", None)
    patterns = getattr(exclusions, "generated_and_lockfiles", ())
    return tuple(patterns) if isinstance(patterns, tuple) else ()


def is_critical_path(path: str, policy: object | None = None) -> bool:
    """Whether a path is a critical code path under the policy or the built-in critical areas."""
    try:
        from firmsafe.policy import assign_module, is_excluded

        if _policy_exclusions(policy) and is_excluded(path, _policy_exclusions(policy)):
            return False
        rules = _policy_rules(policy)
        if rules and assign_module(path, rules) is not None:
            return True
    except Exception:
        pass
    return bool(CRITICAL_PATH_RE.search(path.replace("\\", "/")))


def _module_path(path: str, policy: object | None) -> str:
    try:
        from firmsafe.policy import assign_module

        rules = _policy_rules(policy)
        if rules:
            found = assign_module(path, rules)
            if found:
                return found
    except Exception:
        pass
    normalized = path.replace("\\", "/").lstrip("/")
    directory = normalized.rsplit("/", 1)[0] if "/" in normalized else ""
    return directory or "_root"


def match_signal_controls(
    file_diff: FileDiff,
    catalog: ControlCatalog,
) -> tuple[str, ...]:
    """Map high-signal diff tokens deterministically to catalog control IDs."""
    contents = [
        line.content
        for hunk in file_diff.hunks
        for line in hunk.lines
        if line.kind != "no_newline"
    ]
    matched: list[str] = []
    for control in catalog.controls:
        for pattern_text in control.triage_patterns:
            try:
                pattern = re.compile(pattern_text, re.IGNORECASE)
            except re.error:
                continue
            if any(pattern.search(content) for content in contents):
                matched.append(control.control_id)
                break
    return tuple(matched)


def triage_file(
    file_diff: FileDiff,
    policy: object | None = None,
    *,
    catalog: ControlCatalog | None = None,
    trigger_scope: str | None = None,
) -> TriageFile | None:
    if not isinstance(file_diff, FileDiff):
        return None
    path = file_diff.path
    if file_diff.is_binary or not file_diff.hunks or is_sensitive_path(path):
        return None
    scope = trigger_scope or _safe_config(policy).trigger_scope
    if scope == "all_code":
        excluded = False
        try:
            from firmsafe.policy import is_excluded

            exclusions = _policy_exclusions(policy)
            excluded = bool(exclusions) and is_excluded(path, exclusions)
        except Exception:
            excluded = False
        if excluded:
            return None
        matched = match_signal_controls(file_diff, catalog or load_catalog())
        return TriageFile(
            path=path,
            module_path=_module_path(path, policy),
            matched_controls=matched,
            file_diff=file_diff,
        )
    critical_path = is_critical_path(path, policy)
    if scope == "critical_paths_only":
        if not critical_path:
            return None
        matched = match_signal_controls(file_diff, catalog or load_catalog())
        return TriageFile(
            path=path,
            module_path=_module_path(path, policy),
            matched_controls=matched,
            file_diff=file_diff,
        )
    matched = match_signal_controls(file_diff, catalog or load_catalog())
    if not critical_path and not matched:
        return None
    return TriageFile(
        path=path,
        module_path=_module_path(path, policy),
        matched_controls=matched,
        file_diff=file_diff,
    )


def triage_files(
    file_diffs: Iterable[FileDiff],
    policy: object | None = None,
    *,
    catalog: ControlCatalog | None = None,
    trigger_scope: str | None = None,
    max_files: int | None = None,
) -> TriageResult:
    items = [item for item in file_diffs if isinstance(item, FileDiff)]
    loaded_catalog = catalog or load_catalog()
    config = _safe_config(policy)
    scope = trigger_scope or config.trigger_scope
    limit = max_files if max_files is not None else config.max_llm_files_per_pr
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        limit = config.max_llm_files_per_pr
    selected: list[TriageFile] = []
    dropped_sensitive: list[str] = []
    for file_diff in sorted(items, key=lambda item: item.path):
        path = file_diff.path
        if file_diff.is_binary or not file_diff.hunks or is_sensitive_path(path):
            if file_diff.is_binary or is_sensitive_path(path):
                dropped_sensitive.append(path)
            continue
        decision = triage_file(file_diff, policy, catalog=loaded_catalog, trigger_scope=scope)
        if decision is not None:
            selected.append(decision)
    selected.sort(
        key=lambda item: (
            0 if is_critical_path(item.path, policy) else 1,
            0 if item.matched_controls else 1,
            item.path,
        )
    )
    return TriageResult(
        files=tuple(selected[:limit]),
        files_triaged=len(items),
        dropped_sensitive=tuple(sorted(set(dropped_sensitive))),
    )


def triage_diff(
    diff_text: str,
    policy: object | None = None,
    *,
    catalog: ControlCatalog | None = None,
    trigger_scope: str | None = None,
    max_files: int | None = None,
) -> TriageResult:
    return triage_files(
        parse_diff(diff_text),
        policy,
        catalog=catalog,
        trigger_scope=trigger_scope,
        max_files=max_files,
    )


__all__ = [
    "CRITICAL_PATH_RE",
    "TriageFile",
    "TriageResult",
    "is_critical_path",
    "match_signal_controls",
    "triage_diff",
    "triage_file",
    "triage_files",
]
