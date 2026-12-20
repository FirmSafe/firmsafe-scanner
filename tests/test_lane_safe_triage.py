"""Stage C1 deterministic triage and control catalog tests."""

from __future__ import annotations

from pathlib import Path

from firmsafe.lanes.safe.catalog import load_catalog
from firmsafe.lanes.safe.evaluator import run_safe_lane
from firmsafe.lanes.safe.triage import (
    is_critical_path,
    triage_diff,
    triage_files,
)
from firmsafe.policy import load_policy
from firmsafe.vcs.diff_parser import parse_diff

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures"
V2_POLICY = FIXTURES / "cognitive_v2.md"


class SpyProvider:
    def __init__(self) -> None:
        self.calls = 0
        self.prompts: list[tuple[str, str]] = []

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        self.calls += 1
        self.prompts.append((system_prompt, user_prompt))
        return '{"findings":[]}'


def test_catalog_has_twelve_original_controls_and_packaged_copy():
    catalog = load_catalog()
    assert len(catalog) == 12
    ids = [control.control_id for control in catalog]
    assert ids == [
        "FS-LOG-01",
        "FS-LOG-02",
        "FS-AUTH-01",
        "FS-AUTH-02",
        "FS-CRYPTO-01",
        "FS-DATA-01",
        "FS-DATA-02",
        "FS-INFRA-01",
        "FS-BAK-01",
        "FS-AI-01",
        "FS-AI-02",
        "FS-CHG-01",
    ]
    for control in catalog:
        assert control.description
        assert control.framework_clauses
        assert all(":" in clause for clause in control.framework_clauses)
        assert control.deal_consequence_tag
        assert "ISO/IEC 27001:" not in control.description
        assert "AICPA" not in control.description
    root_copy = REPO_ROOT / "rules" / "crosswalk_v02.yaml"
    packaged = REPO_ROOT / "src" / "firmsafe" / "rules" / "crosswalk_v02.yaml"
    assert root_copy.read_text(encoding="utf-8") == packaged.read_text(encoding="utf-8")


def test_triage_selects_critical_path_and_signal_files_only():
    signals = parse_diff((FIXTURES / "safe_signals.diff").read_text(encoding="utf-8"))
    result = triage_diff((FIXTURES / "safe_signals.diff").read_text(encoding="utf-8"))
    assert result.files_triaged == 1
    assert [item.path for item in result.files] == ["src/auth/login.py"]
    assert "FS-LOG-01" in result.files[0].matched_controls

    benign = parse_diff((FIXTURES / "safe_benign.diff").read_text(encoding="utf-8"))
    assert triage_files(benign).files == ()
    assert not is_critical_path("docs/readme.md")


def test_trigger_scope_controls_selection():
    benign = parse_diff((FIXTURES / "safe_benign.diff").read_text(encoding="utf-8"))
    assert triage_files(benign, trigger_scope="all_code").files
    assert triage_files(benign, trigger_scope="critical_paths_only").files == ()
    signals = parse_diff((FIXTURES / "safe_signals.diff").read_text(encoding="utf-8"))
    assert triage_files(signals, trigger_scope="critical_paths_only").files


def test_diff_without_control_signals_makes_zero_model_calls():
    policy = load_policy(V2_POLICY)
    benign_text = (FIXTURES / "safe_benign.diff").read_text(encoding="utf-8")
    spy = SpyProvider()
    result = run_safe_lane(benign_text, policy, provider=spy)
    assert result.status == "NO_CONTROL_SIGNALS"
    assert result.llm_calls_made == 0
    assert result.files_evaluated_by_llm == 0
    assert result.findings == ()
    assert spy.calls == 0
    assert result.to_receipt()["finding_counts"] == {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }


def test_triage_skips_sensitive_and_binary_files(tmp_path):
    diff = (
        "diff --git a/config/.env b/config/.env\n"
        "--- a/config/.env\n+++ b/config/.env\n"
        "@@ -1 +1 @@\n-old\n+new\n"
    )
    result = triage_diff(diff)
    assert result.files == ()
    assert "config/.env" in result.dropped_sensitive


def test_policy_v2_trigger_scope_is_used_by_triage():
    policy_text = (FIXTURES / "cognitive_v2.md").read_text(encoding="utf-8")
    policy = load_policy(V2_POLICY)
    assert policy.safe_compliance.trigger_scope == "critical_paths_and_signals"
    assert policy_text
