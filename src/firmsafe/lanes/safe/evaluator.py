"""Stage C2: BYO-LLM structured evaluation with strict deterministic validation."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterable

from firmsafe.lanes.safe.catalog import ControlCatalog, load_catalog
from firmsafe.lanes.safe.prompts import build_prompts
from firmsafe.lanes.safe.providers import build_provider_from_env
from firmsafe.lanes.safe.providers.base import LLMProvider
from firmsafe.lanes.safe.triage import TriageFile, _module_path, triage_files
from firmsafe.models import (
    SEVERITIES,
    SafeComplianceConfig,
    SafeFinding,
    SafeLaneResult,
)
from firmsafe.security.sanitizer import prepare_for_llm, sanitize_diff
from firmsafe.vcs.diff_parser import FileDiff, parse_diff

MIN_CONFIDENCE = 0.75
MAX_MODEL_RESPONSE_CHARS = 2 * 1024 * 1024

_FENCED_BLOCK_RE = re.compile(r"```[^\n]*\n[\s\S]*?```")
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")


def strip_code_snippets(text: str) -> str:
    """Remove long inline code spans and fenced blocks from model prose."""
    if not isinstance(text, str):
        return ""
    cleaned = _FENCED_BLOCK_RE.sub(" ", text)

    def replace_inline(match: re.Match[str]) -> str:
        if len(match.group(1)) > 24:
            return " "
        return match.group(0)

    return _INLINE_CODE_RE.sub(replace_inline, cleaned)


def _safe_config(policy: object | None) -> SafeComplianceConfig:
    config = getattr(policy, "safe_compliance", None)
    if isinstance(config, SafeComplianceConfig):
        return config
    return SafeComplianceConfig()


def _parse_json_object(text: str) -> dict[str, Any] | None:
    if not isinstance(text, str) or len(text) > MAX_MODEL_RESPONSE_CHARS:
        return None
    candidate = text.strip()
    if not candidate:
        return None
    try:
        parsed = json.loads(candidate)
        if isinstance(parsed, dict):
            return parsed
    except (json.JSONDecodeError, RecursionError, ValueError):
        pass
    fenced = re.search(r"```(?:json)?\s*([\s\S]*?)```", candidate, re.IGNORECASE)
    if fenced:
        try:
            parsed = json.loads(fenced.group(1).strip())
            if isinstance(parsed, dict):
                return parsed
        except (json.JSONDecodeError, RecursionError, ValueError):
            pass
    start = candidate.find("{")
    end = candidate.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(candidate[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except (json.JSONDecodeError, RecursionError, ValueError):
            pass
    return None


def _as_file_diffs(file_diffs: Iterable[FileDiff] | str) -> tuple[FileDiff, ...]:
    if isinstance(file_diffs, str):
        return parse_diff(file_diffs)
    return tuple(item for item in file_diffs if isinstance(item, FileDiff))


def _coordinates(file_diffs: Iterable[FileDiff]) -> dict[str, set[int]]:
    coordinates: dict[str, set[int]] = {}
    for file_diff in file_diffs:
        coordinates[file_diff.path] = set(file_diff.coordinate_map.keys())
    return coordinates


def _module_path_for(path: str, policy: object | None) -> str:
    return _module_path(path, policy)


def _finding_id(control_id: str, file_path: str, line_number: int) -> str:
    return hashlib.sha256(
        f"{control_id}:{file_path}:{line_number}".encode("utf-8")
    ).hexdigest()


def validate_model_response(
    response_text: str,
    file_diffs: Iterable[FileDiff] | str,
    policy: object | None = None,
    *,
    catalog: ControlCatalog | None = None,
) -> tuple[SafeFinding, ...]:
    """Keep only findings whose control, file, line and confidence all check out."""
    loaded_catalog = catalog or load_catalog()
    parsed = _parse_json_object(response_text)
    if parsed is None:
        return ()
    raw_findings = parsed.get("findings")
    if not isinstance(raw_findings, list):
        return ()
    diffs = _as_file_diffs(file_diffs)
    coordinates = _coordinates(diffs)
    unique: dict[str, SafeFinding] = {}
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        control_id = item.get("control_id")
        if not isinstance(control_id, str) or loaded_catalog.get(control_id) is None:
            continue
        control = loaded_catalog.require(control_id)
        file_path = item.get("file_path")
        if not isinstance(file_path, str) or file_path not in coordinates:
            continue
        new_line = item.get("new_line")
        if isinstance(new_line, bool) or not isinstance(new_line, int):
            continue
        if new_line < 1 or new_line not in coordinates[file_path]:
            continue
        confidence = item.get("confidence")
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            continue
        confidence_value = float(confidence)
        if not MIN_CONFIDENCE <= confidence_value <= 1.0:
            continue
        severity_raw = item.get("severity", "MEDIUM")
        severity = severity_raw.upper() if isinstance(severity_raw, str) else ""
        if severity not in SEVERITIES:
            continue
        # Free-text rationale and remediation_hint are intentionally never read
        # into the receipt; model-supplied clauses are ignored as well.
        finding = SafeFinding(
            finding_id=_finding_id(control_id, file_path, new_line),
            control_id=control_id,
            signal_category=control.signal_category,
            severity=severity,
            confidence=confidence_value,
            module_path=_module_path_for(file_path, policy),
            file_path=file_path,
            line_number=new_line,
            framework_clauses=control.framework_clauses,
            deal_consequence_tag=control.deal_consequence_tag,
        )
        existing = unique.get(finding.finding_id)
        if existing is None or finding.confidence > existing.confidence:
            unique[finding.finding_id] = finding
    return tuple(
        sorted(
            unique.values(),
            key=lambda finding: (
                finding.file_path,
                finding.line_number,
                finding.control_id,
            ),
        )
    )


validate_findings = validate_model_response


def run_safe_lane(
    file_diffs: Iterable[FileDiff] | str,
    policy: object | None = None,
    *,
    provider: LLMProvider | None = None,
    catalog: ControlCatalog | None = None,
    environ: dict[str, str] | None = None,
) -> SafeLaneResult:
    """Run triage, sanitization and one structured model evaluation."""
    diffs = _as_file_diffs(file_diffs)
    loaded_catalog = catalog or load_catalog()
    triage = triage_files(diffs, policy, catalog=loaded_catalog)
    if not triage.files:
        return SafeLaneResult(
            status="NO_CONTROL_SIGNALS",
            files_triaged=triage.files_triaged,
            files_evaluated_by_llm=0,
            llm_calls_made=0,
            findings=(),
        )
    config = _safe_config(policy)
    selected_diffs = [item.file_diff for item in triage.files]
    sanitized_result = prepare_for_llm(
        selected_diffs,
        policy=policy,
        max_files=config.max_llm_files_per_pr,
        max_chars=config.max_diff_chars_per_file,
    )
    if not sanitized_result.files:
        return SafeLaneResult(
            status="NO_CONTROL_SIGNALS",
            files_triaged=triage.files_triaged,
            files_evaluated_by_llm=0,
            llm_calls_made=0,
            findings=(),
        )
    active_provider = provider
    if active_provider is None:
        active_provider = build_provider_from_env(environ)
        if active_provider is None:
            return SafeLaneResult(
                status="NO_PROVIDER",
                files_triaged=triage.files_triaged,
                files_evaluated_by_llm=0,
                llm_calls_made=0,
                findings=(),
            )
    context_notes = getattr(policy, "context_notes", "") if policy is not None else ""
    system_prompt, user_prompt = build_prompts(
        sanitized_result.files,
        loaded_catalog,
        context_notes=context_notes if isinstance(context_notes, str) else "",
    )
    response_text = active_provider.complete(system_prompt, user_prompt)
    findings = validate_model_response(
        response_text,
        diffs,
        policy,
        catalog=loaded_catalog,
    )
    return SafeLaneResult(
        status="COMPLETED",
        files_triaged=triage.files_triaged,
        files_evaluated_by_llm=len(sanitized_result.files),
        llm_calls_made=1,
        findings=findings,
    )


evaluate_diff = run_safe_lane
evaluate_files = run_safe_lane


__all__ = [
    "MIN_CONFIDENCE",
    "evaluate_diff",
    "evaluate_files",
    "run_safe_lane",
    "sanitize_diff",
    "strip_code_snippets",
    "validate_findings",
    "validate_model_response",
]
