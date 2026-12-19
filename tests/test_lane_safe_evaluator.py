"""Stage C2 evaluator validation and receipt tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firmsafe.lanes.safe.catalog import load_catalog
from firmsafe.lanes.safe.evaluator import (
    MIN_CONFIDENCE,
    run_safe_lane,
    strip_code_snippets,
    validate_model_response,
)
from firmsafe.models import (
    MAX_SAFE_FILE_PATH_CHARS,
    MAX_SAFE_MODULE_PATH_CHARS,
    SafeFinding,
)
from firmsafe.policy import load_policy
from firmsafe.vcs.diff_parser import parse_diff

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
V2_POLICY = FIXTURES / "cognitive_v2.md"
SIGNALS_DIFF = (FIXTURES / "safe_signals.diff").read_text(encoding="utf-8")


class RecordingProvider:
    def __init__(self, response_text: str) -> None:
        self.response_text = response_text
        self.calls = 0
        self.prompts: list[tuple[str, str]] = []

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        self.calls += 1
        self.prompts.append((system_prompt, user_prompt))
        return self.response_text


def valid_response(findings: list[dict]) -> str:
    return json.dumps({"findings": findings})


def base_finding(**overrides: object) -> dict:
    finding = {
        "control_id": "FS-LOG-01",
        "severity": "HIGH",
        "confidence": 0.92,
        "file_path": "src/auth/login.py",
        "new_line": 3,
        "rationale": "Some free text that must not be exported",
        "remediation_hint": "Some remediation text",
        "framework_clauses": ["FAKE:CLAUSE"],
    }
    finding.update(overrides)
    return finding


def test_valid_model_response_keeps_catalog_clauses_and_drops_model_text():
    catalog = load_catalog()
    policy = load_policy(V2_POLICY)
    provider = RecordingProvider(valid_response([base_finding()])) 
    result = run_safe_lane(SIGNALS_DIFF, policy, provider=provider)
    assert result.status == "COMPLETED"
    assert result.llm_calls_made == 1
    assert result.files_evaluated_by_llm == 1
    assert result.files_triaged == 1
    assert provider.calls == 1
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.control_id == "FS-LOG-01"
    assert finding.signal_category == "LOG_RETENTION_REDUCED"
    assert finding.framework_clauses == catalog.require("FS-LOG-01").framework_clauses
    assert "FAKE:CLAUSE" not in finding.framework_clauses
    receipt = finding.to_receipt()
    assert set(receipt) == {
        "finding_id",
        "control_id",
        "signal_category",
        "severity",
        "confidence",
        "module_path",
        "file_path",
        "line_number",
        "framework_clauses",
        "deal_consequence_tag",
    }
    dumped = json.dumps(result.to_receipt())
    assert "Some free text" not in dumped
    assert "Some remediation text" not in dumped
    assert "rationale" not in dumped and "remediation_hint" not in dumped
    system_prompt, user_prompt = provider.prompts[0]
    assert "FS-LOG-01" in system_prompt
    assert "[REDACTED_SECRET:GITHUB_TOKEN]" in user_prompt
    assert "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in user_prompt


def test_unknown_control_wrong_line_low_confidence_and_bad_path_are_dropped():
    file_diffs = parse_diff(SIGNALS_DIFF)
    response = valid_response(
        [
            base_finding(),
            base_finding(control_id="FS-FAKE-99"),
            base_finding(control_id="FAKE:CLAUSE"),
            base_finding(new_line=999),
            base_finding(new_line=0),
            base_finding(file_path="src/other/file.py"),
            base_finding(confidence=MIN_CONFIDENCE - 0.01),
            base_finding(confidence=True),
            base_finding(severity="SEVERE"),
        ]
    )
    findings = validate_model_response(response, file_diffs)
    assert len(findings) == 1
    assert findings[0].control_id == "FS-LOG-01"
    assert findings[0].line_number == 3


def test_malformed_and_fenced_model_output_is_handled_safely():
    file_diffs = parse_diff(SIGNALS_DIFF)
    assert validate_model_response("not json", file_diffs) == ()
    assert validate_model_response('{"findings": "nope"}', file_diffs) == ()
    assert validate_model_response("[]", file_diffs) == ()
    fenced = "```json\n" + valid_response([base_finding()]) + "\n```"
    findings = validate_model_response(fenced, file_diffs)
    assert len(findings) == 1


def test_strip_code_snippets_removes_long_code_and_blocks():
    text = "Before ```\nselect * from secrets;\n``` after `short` and `this is a very long code snippet indeed`"
    cleaned = strip_code_snippets(text)
    assert "select *" not in cleaned
    assert "this is a very long" not in cleaned
    assert "short" in cleaned


def test_safe_finding_paths_are_length_bounded():
    base = dict(
        finding_id="a" * 64,
        control_id="FS-LOG-01",
        signal_category="LOG_RETENTION_REDUCED",
        severity="HIGH",
        confidence=0.9,
        deal_consequence_tag="AUDIT_EXCEPTION_RISK",
    )
    with pytest.raises(ValueError):
        SafeFinding(
            module_path="src",
            file_path="f" * (MAX_SAFE_FILE_PATH_CHARS + 1),
            line_number=1,
            framework_clauses=("ISO_27001_2022:A.8.15",),
            **base,
        )
    with pytest.raises(ValueError):
        SafeFinding(
            module_path="m" * (MAX_SAFE_MODULE_PATH_CHARS + 1),
            file_path="src/auth/login.py",
            line_number=1,
            framework_clauses=("ISO_27001_2022:A.8.15",),
            **base,
        )


def test_duplicate_findings_are_folded_and_sorted():
    file_diffs = parse_diff(SIGNALS_DIFF)
    response = valid_response(
        [
            base_finding(confidence=0.80),
            base_finding(confidence=0.95),
            base_finding(control_id="FS-CRYPTO-01", new_line=2),
        ]
    )
    findings = validate_model_response(response, file_diffs)
    assert len(findings) == 2
    assert findings[0].line_number <= findings[1].line_number
    log = next(item for item in findings if item.control_id == "FS-LOG-01")
    assert log.confidence == 0.95
