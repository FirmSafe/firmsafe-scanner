"""Standard-library isolation, schema parity, non-echoing verifier failures, the Markdown report, CLI exit codes and the GitHub Action."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

from firmsafe import ingest_github, verify_export as ve
from firmsafe.models import ExportVerificationError

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src" / "firmsafe"

STOCK_SECRET = "sk_live_secret_999"


def valid_export() -> dict:
    return {
        "schema_version": "0.1.0",
        "generated_at_utc": "2026-10-05T12:00:00Z",
        "window_days": 90,
        "policy_mode": "explicit",
        "privacy_policy": {"min_contributors_k": 3, "min_large_prs_n": 3, "contributor_window_days": 180},
        "repo_overview": {
            "total_merged_prs_analyzed": 312,
            "bots_and_excluded_prs_skipped": 74,
            "critical_path_merged_prs": 43,
            "critical_path_pr_share_pct": 13.8,
        },
        "critical_path_modules": [
            {
                "module_path": "services/billing",
                "status": "REPORTED",
                "basis": "COGNITIVE_MD",
                "large_critical_path_pr_count": 9,
                "folded_duplicate_pr_count": 4,
                "zero_comment_approval_rate": 0.444,
                "fast_uncommented_approval_rate": 0.222,
                "median_last_push_to_approval_min": 4.2,
                "post_first_review_commit_ratio": 0.111,
                "risk_flag": "HIGH_REVIEW_COMPRESSION",
            },
            {"module_path": "services/payments/ledger", "status": "SUPPRESSED_K_ANONYMITY", "basis": "CODEOWNERS"},
            {"module_path": "db", "status": "SUPPRESSED_LOW_SAMPLE", "basis": "FILE_TREE"},
        ],
    }


def write(tmp_path: Path, payload: object, name: str = "firmsafe-summary.json") -> Path:
    target = tmp_path / name
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def run_verify(target: Path, capsys, keep_on_fail: bool = False) -> int:
    code = ve.verify_file(target, keep_on_fail=keep_on_fail)
    captured = capsys.readouterr()
    run_verify.out = captured.out
    run_verify.err = captured.err
    return code


# --- Standard library isolation ----------------------------------------------


def imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            roots.add((node.module or "").split(".")[0])
    return roots


@pytest.mark.parametrize(
    "relative, extra",
    [
        ("src/firmsafe/__init__.py", set()),
        ("src/firmsafe/verify_export.py", set()),
        ("scripts/verify_export.py", {"firmsafe"}),
    ],
)
def test_stdlib_only_sources(relative: str, extra: set[str]):
    path = REPO_ROOT / relative
    assert path.exists()
    roots = imported_roots(path)
    assert roots <= set(sys.stdlib_module_names) | extra, roots - set(sys.stdlib_module_names) - extra
    assert "yaml" not in roots and "requests" not in roots and "firmsafe" not in roots - extra


def test_verifier_and_package_root_import_without_any_packages(tmp_path):
    target = write(tmp_path, valid_export())
    # -S disables site-packages, so PyYAML and every other installed package are unavailable.
    completed = subprocess.run(
        [sys.executable, "-S", "-I", str(REPO_ROOT / "scripts" / "verify_export.py"), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.startswith("[FIRMSAFE-VERIFY-PASS] verifier=0.2.0 sha256=")
    assert target.exists()


def test_models_error_is_a_verification_failure():
    failure = ExportVerificationError("RULE_SCHEMA_TYPE", "$.window_days")
    assert isinstance(failure, ve.VerificationFailure)
    assert str(failure) == "rule=RULE_SCHEMA_TYPE path=$.window_days"


# --- Schema parity -----------------------------------------------------------


def test_verifier_key_sets_match_the_json_schema():
    schema = json.loads((REPO_ROOT / "schemas" / "firmsafe-summary.schema.json").read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    properties = schema["properties"]
    assert ve.ROOT_KEYS == frozenset(properties) == frozenset(schema["required"])
    assert schema["additionalProperties"] is False
    privacy = properties["privacy_policy"]
    assert ve.PRIVACY_POLICY_KEYS == frozenset(privacy["required"]) == frozenset(privacy["properties"])
    assert privacy["additionalProperties"] is False
    overview = properties["repo_overview"]
    assert ve.REPO_OVERVIEW_KEYS == frozenset(overview["required"]) == frozenset(overview["properties"])
    assert overview["additionalProperties"] is False
    suppressed, reported = properties["critical_path_modules"]["items"]["oneOf"]
    assert ve.SUPPRESSED_MODULE_KEYS == frozenset(suppressed["required"]) == frozenset(suppressed["properties"])
    assert suppressed["additionalProperties"] is False
    assert ve.REPORTED_MODULE_KEYS == frozenset(reported["required"]) == frozenset(reported["properties"])
    assert reported["additionalProperties"] is False
    assert suppressed["properties"]["status"]["enum"] == ["SUPPRESSED_K_ANONYMITY", "SUPPRESSED_LOW_SAMPLE"]
    for shape in (suppressed, reported):
        assert "basis" in shape["required"]
        assert set(shape["properties"]["basis"]["enum"]) == ve.MODULE_BASES
        assert shape["properties"]["basis"]["enum"] == ["COGNITIVE_MD", "CODEOWNERS", "BRANCH_RULE", "FILE_TREE", "KEYWORD"]
    assert set(reported["properties"]["risk_flag"]["enum"]) == ve.RISK_FLAGS
    assert reported["properties"]["large_critical_path_pr_count"]["minimum"] == 3
    folded = reported["properties"]["folded_duplicate_pr_count"]
    assert folded["type"] == "integer" and folded["minimum"] == 0
    assert "folded_duplicate_pr_count" not in suppressed["properties"]
    assert set(properties["policy_mode"]["enum"]) == {"explicit", "heuristic"}
    assert ve.MODULE_PATH_PATTERN.pattern == reported["properties"]["module_path"]["pattern"]


# --- Passing exports ---------------------------------------------------------


def test_valid_export_passes_and_prints_a_receipt(tmp_path, capsys):
    target = write(tmp_path, valid_export())
    raw = target.read_bytes()
    assert ve.verify_json_bytes(raw) == hashlib.sha256(raw).hexdigest()
    assert run_verify(target, capsys) == 0
    assert run_verify.err == ""
    assert run_verify.out == f"[FIRMSAFE-VERIFY-PASS] verifier=0.2.0 sha256={hashlib.sha256(raw).hexdigest()}\n"
    assert target.exists()


def test_heuristic_export_with_no_modules_and_null_median_passes(tmp_path, capsys):
    payload = valid_export()
    payload["policy_mode"] = "heuristic"
    payload["window_days"] = 366
    payload["repo_overview"] = {
        "total_merged_prs_analyzed": 0,
        "bots_and_excluded_prs_skipped": 0,
        "critical_path_merged_prs": 0,
        "critical_path_pr_share_pct": 0.0,
    }
    payload["critical_path_modules"] = [
        {
            "module_path": "_root",
            "status": "REPORTED",
            "basis": "KEYWORD",
            "large_critical_path_pr_count": 3,
            "folded_duplicate_pr_count": 0,
            "zero_comment_approval_rate": 0,
            "fast_uncommented_approval_rate": 1,
            "median_last_push_to_approval_min": None,
            "post_first_review_commit_ratio": 0.3,
            "risk_flag": "HEALTHY_OVERSIGHT",
        }
    ]
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 0
    assert run_verify.err == ""


def test_file_is_stable_across_runs_and_verifier_is_deterministic(tmp_path, capsys):
    target = write(tmp_path, valid_export())
    first = ve.verify_json_bytes(target.read_bytes())
    assert run_verify(target, capsys) == 0 and run_verify(target, capsys) == 0
    assert ve.verify_json_bytes(target.read_bytes()) == first


# --- Non-echoing poisoned payloads -------------------------------------------


POISONED = [
    pytest.param(lambda d: d["critical_path_modules"][0].__setitem__("module_path", "services/alice@example.com"),
                 "alice@example.com", "RULE_FORBIDDEN_EMAIL", "$.critical_path_modules[0].module_path", id="email"),
    pytest.param(lambda d: d["critical_path_modules"][1].__setitem__("module_path", "@alice-billing"),
                 "@alice", "RULE_FORBIDDEN_HANDLE", "$.critical_path_modules[1].module_path", id="handle-at-start"),
    pytest.param(lambda d: d["critical_path_modules"][1].__setitem__("module_path", "team @alice"),
                 "@alice", "RULE_FORBIDDEN_HANDLE", "$.critical_path_modules[1].module_path", id="handle-after-space"),
    pytest.param(lambda d: d["critical_path_modules"][2].__setitem__("module_path", "services/" + "a1" * 20),
                 "a1" * 20, "RULE_FORBIDDEN_HEX_DIGEST", "$.critical_path_modules[2].module_path", id="sha40"),
    pytest.param(lambda d: d["critical_path_modules"][0].__setitem__("module_path", "@@ -1,2 +1,2 @@"), "@@ -1,2 +1,2 @@",
                 "RULE_FORBIDDEN_DIFF_OR_CODE", "$.critical_path_modules[0].module_path", id="diff-hunk"),
    pytest.param(lambda d: d["critical_path_modules"][2].__setitem__("large_critical_path_pr_count", 1), "1",
                 "RULE_SCHEMA_KEYS", "$.critical_path_modules[2].large_critical_path_pr_count", id="leaked-number"),
    pytest.param(lambda d: d.__setitem__("window_days", True), "true",
                 "RULE_SCHEMA_TYPE", "$.window_days", id="bool-as-int"),
    pytest.param(lambda d: d.__setitem__(STOCK_SECRET, 1), STOCK_SECRET, "RULE_SCHEMA_KEYS", "$.<unknown_key>", id="unknown-root-key"),
]


@pytest.mark.parametrize("poison, secret, rule, path", POISONED)
def test_poisoned_exports_fail_without_echoing(tmp_path, capsys, poison, secret, rule, path):
    payload = valid_export()
    poison(payload)
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 2
    assert run_verify.err == f"[FIRMSAFE-VERIFY-FAIL] rule={rule} path={path}\n"
    assert run_verify.out == ""
    combined = run_verify.out + run_verify.err
    assert secret not in combined
    assert not target.exists()


def test_unknown_keys_are_never_echoed_at_any_depth(tmp_path, capsys):
    cases = [
        (lambda d: d["privacy_policy"].__setitem__("alice@example.com", 1), "$.privacy_policy.<unknown_key>"),
        (lambda d: d["repo_overview"].__setitem__("@alice", 1), "$.repo_overview.<unknown_key>"),
        (lambda d: d["critical_path_modules"][0].__setitem__("0" * 64, 1), "$.critical_path_modules[0].<unknown_key>"),
        (lambda d: d["critical_path_modules"][0].__setitem__("risk_flag", ["alice@example.com"]), "$.critical_path_modules[0].risk_flag[0]"),
        (lambda d: d["critical_path_modules"].append("alice@example.com"), "$.critical_path_modules[3]"),
        (lambda d: d.__setitem__("policy_mode", "alice@example.com"), "$.policy_mode"),
        (lambda d: d["repo_overview"].__setitem__("critical_path_merged_prs", {"alice@example.com": 1}), "$.repo_overview.critical_path_merged_prs.<unknown_key>"),
    ]
    for poison, expected_path in cases:
        payload = valid_export()
        poison(payload)
        target = write(tmp_path, payload)
        assert run_verify(target, capsys) == 2
        assert run_verify.err.endswith(f"path={expected_path}\n"), run_verify.err
        assert "alice" not in run_verify.err and "alice" not in run_verify.out
        assert not target.exists()


def test_key_with_control_character_is_reported_without_echo(tmp_path, capsys):
    target = tmp_path / "firmsafe-summary.json"
    body = json.dumps(valid_export()).replace('"window_days"', '"win\\ndows_days_secret"')
    target.write_text(body, encoding="utf-8")
    assert run_verify(target, capsys) == 2
    assert run_verify.err == "[FIRMSAFE-VERIFY-FAIL] rule=RULE_CONTROL_CHAR path=$.<unknown_key>\n"


def test_hex_digest_in_any_string_is_caught(tmp_path, capsys):
    payload = valid_export()
    payload["critical_path_modules"][0]["risk_flag"] = "b" * 64
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 2
    assert run_verify.err == (
        "[FIRMSAFE-VERIFY-FAIL] rule=RULE_FORBIDDEN_HEX_DIGEST path=$.critical_path_modules[0].risk_flag\n"
    )


def test_brace_and_semicolon_are_treated_as_code(tmp_path, capsys):
    payload = valid_export()
    payload["critical_path_modules"][0]["module_path"] = "services/billing;"
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 2
    assert "rule=RULE_FORBIDDEN_DIFF_OR_CODE path=$.critical_path_modules[0].module_path" in run_verify.err


def test_raw_json_tricks_are_rejected(tmp_path, capsys):
    target = tmp_path / "firmsafe-summary.json"
    cases = {
        "duplicate key": json.dumps(valid_export()).replace('"window_days": 90', '"window_days": 90, "window_days": 90'),
        "not an object": "[1, 2, 3]",
        "nan": json.dumps(valid_export()).replace("13.8", "NaN"),
        "infinity": json.dumps(valid_export()).replace("13.8", "Infinity"),
        "overflow": json.dumps(valid_export()).replace("13.8", "1e400"),
        "empty": "",
        "truncated": json.dumps(valid_export())[:-10],
        "not utf-8": b"\xff\xfe\x00",
        "deeply nested": "[" * 100000 + "]" * 100000,
        "deeply nested object": '{"a":' * 100000 + "1" + "}" * 100000,
    }
    for label, body in cases.items():
        target.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
        assert run_verify(target, capsys) == 2, label
        assert run_verify.err.startswith("[FIRMSAFE-VERIFY-FAIL] rule=RULE_")
        assert run_verify.out == ""
        assert not target.exists(), label
    assert "alice" not in run_verify.err


def test_unlink_failure_still_fails(tmp_path, capsys, monkeypatch):
    target = write(tmp_path, valid_export())
    def cannot_unlink(self):
        raise OSError("read-only file system")

    monkeypatch.setattr(Path, "unlink", cannot_unlink)
    payload = valid_export()
    payload["schema_version"] = "0.2.0"
    target.write_text(json.dumps(payload), encoding="utf-8")
    assert run_verify(target, capsys) == 2
    assert run_verify.err.count("\n") == 2
    assert run_verify.err.startswith("[FIRMSAFE-VERIFY-FAIL] rule=RULE_SCHEMA_VALUE path=$.schema_version\n")
    assert "read-only" not in run_verify.err


@pytest.mark.parametrize(
    "mutate, rule, path",
    [
        (lambda d: d.pop("window_days"), "RULE_SCHEMA_KEYS", "$.window_days"),
        (lambda d: d.__setitem__("window_days", "90"), "RULE_SCHEMA_TYPE", "$.window_days"),
        (lambda d: d.__setitem__("window_days", 0), "RULE_SCHEMA_VALUE", "$.window_days"),
        (lambda d: d.__setitem__("window_days", 367), "RULE_SCHEMA_VALUE", "$.window_days"),
        (lambda d: d.__setitem__("schema_version", "0.2.0"), "RULE_SCHEMA_VALUE", "$.schema_version"),
        (lambda d: d.__setitem__("generated_at_utc", "2026-10-05T12:00:00+00:00"), "RULE_SCHEMA_VALUE", "$.generated_at_utc"),
        (lambda d: d.__setitem__("policy_mode", "automatic"), "RULE_SCHEMA_VALUE", "$.policy_mode"),
        (lambda d: d["privacy_policy"].__setitem__("min_contributors_k", 2), "RULE_SCHEMA_VALUE", "$.privacy_policy.min_contributors_k"),
        (lambda d: d["privacy_policy"].__setitem__("min_large_prs_n", 2), "RULE_SCHEMA_VALUE", "$.privacy_policy.min_large_prs_n"),
        (lambda d: d["privacy_policy"].__setitem__("contributor_window_days", 89), "RULE_SCHEMA_VALUE", "$.privacy_policy.contributor_window_days"),
        (lambda d: d["privacy_policy"].__setitem__("min_contributors_k", True), "RULE_SCHEMA_TYPE", "$.privacy_policy.min_contributors_k"),
        (lambda d: d["privacy_policy"].__setitem__("min_contributors_k", 3.0), "RULE_SCHEMA_TYPE", "$.privacy_policy.min_contributors_k"),
        (lambda d: d["repo_overview"].__setitem__("total_merged_prs_analyzed", -1), "RULE_SCHEMA_VALUE", "$.repo_overview.total_merged_prs_analyzed"),
        (lambda d: d["repo_overview"].__setitem__("critical_path_pr_share_pct", "13.8"), "RULE_SCHEMA_TYPE", "$.repo_overview.critical_path_pr_share_pct"),
        (lambda d: d["repo_overview"].__setitem__("critical_path_pr_share_pct", 100.1), "RULE_SCHEMA_VALUE", "$.repo_overview.critical_path_pr_share_pct"),
        (lambda d: d["repo_overview"].__setitem__("critical_path_pr_share_pct", True), "RULE_SCHEMA_TYPE", "$.repo_overview.critical_path_pr_share_pct"),
        (lambda d: d.__setitem__("critical_path_modules", {"0": {}}), "RULE_SCHEMA_TYPE", "$.critical_path_modules"),
        (lambda d: d["critical_path_modules"].__setitem__(0, "services/billing"), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0]"),
        (lambda d: d["critical_path_modules"][0].__setitem__("status", "REPORTED "), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].status"),
        (lambda d: d["critical_path_modules"][0].pop("basis"), "RULE_SCHEMA_KEYS", "$.critical_path_modules[0].basis"),
        (lambda d: d["critical_path_modules"][1].pop("basis"), "RULE_SCHEMA_KEYS", "$.critical_path_modules[1].basis"),
        (lambda d: d["critical_path_modules"][0].__setitem__("basis", "A_GUESS"), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].basis"),
        (lambda d: d["critical_path_modules"][0].__setitem__("basis", ["CODEOWNERS"]), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].basis"),
        (lambda d: d["critical_path_modules"][0].__setitem__("basis", None), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].basis"),
        (lambda d: d["critical_path_modules"][0].__setitem__("status", "HIDDEN"), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].status"),
        (lambda d: d["critical_path_modules"][0].pop("risk_flag"), "RULE_SCHEMA_KEYS", "$.critical_path_modules[0].risk_flag"),
        (lambda d: d["critical_path_modules"][0].__setitem__("large_critical_path_pr_count", 2), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].large_critical_path_pr_count"),
        (lambda d: d["critical_path_modules"][0].__setitem__("large_critical_path_pr_count", 3.0), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0].large_critical_path_pr_count"),
        (lambda d: d["critical_path_modules"][0].__setitem__("large_critical_path_pr_count", False), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0].large_critical_path_pr_count"),
        (lambda d: d["critical_path_modules"][0].pop("folded_duplicate_pr_count"), "RULE_SCHEMA_KEYS", "$.critical_path_modules[0].folded_duplicate_pr_count"),
        (lambda d: d["critical_path_modules"][0].__setitem__("folded_duplicate_pr_count", -1), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].folded_duplicate_pr_count"),
        (lambda d: d["critical_path_modules"][0].__setitem__("folded_duplicate_pr_count", True), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0].folded_duplicate_pr_count"),
        (lambda d: d["critical_path_modules"][0].__setitem__("folded_duplicate_pr_count", 4.0), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0].folded_duplicate_pr_count"),
        (lambda d: d["critical_path_modules"][0].__setitem__("zero_comment_approval_rate", 1.5), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].zero_comment_approval_rate"),
        (lambda d: d["critical_path_modules"][0].__setitem__("zero_comment_approval_rate", "0.444"), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0].zero_comment_approval_rate"),
        (lambda d: d["critical_path_modules"][0].__setitem__("median_last_push_to_approval_min", -0.5), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].median_last_push_to_approval_min"),
        (lambda d: d["critical_path_modules"][0].__setitem__("median_last_push_to_approval_min", "4.2"), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0].median_last_push_to_approval_min"),
        (lambda d: d["critical_path_modules"][0].__setitem__("risk_flag", "HIGH"), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].risk_flag"),
        (lambda d: d["critical_path_modules"][1].__setitem__("median_last_push_to_approval_min", None), "RULE_SCHEMA_KEYS", "$.critical_path_modules[1].median_last_push_to_approval_min"),
        (lambda d: d["critical_path_modules"][2].__setitem__("folded_duplicate_pr_count", 2), "RULE_SCHEMA_KEYS", "$.critical_path_modules[2].folded_duplicate_pr_count"),
        (lambda d: d["critical_path_modules"][1].pop("status"), "RULE_SCHEMA_KEYS", "$.critical_path_modules[1].status"),
        (lambda d: d["critical_path_modules"][1].__setitem__("status", "SUPPRESSED"), "RULE_SCHEMA_VALUE", "$.critical_path_modules[1].status"),
        (lambda d: d["critical_path_modules"].__setitem__(0, []), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0]"),
        (lambda d: d["critical_path_modules"][0].__setitem__("post_first_review_commit_ratio", None), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0].post_first_review_commit_ratio"),
        (lambda d: d["critical_path_modules"][0].__setitem__("post_first_review_commit_ratio", [0.1]), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0].post_first_review_commit_ratio"),
        (lambda d: d["critical_path_modules"][0].__setitem__("post_first_review_commit_ratio", 1.01), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].post_first_review_commit_ratio"),
        (lambda d: d["critical_path_modules"][0].__setitem__("risk_flag", []), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].risk_flag"),
        (lambda d: d["critical_path_modules"][0].__setitem__("risk_flag", {"a": 1}), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].risk_flag"),
        (lambda d: d["critical_path_modules"][0].__setitem__("status", ["REPORTED"]), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].status"),
        (lambda d: d["critical_path_modules"][0].__setitem__("status", {"status": "REPORTED"}), "RULE_SCHEMA_VALUE", "$.critical_path_modules[0].status"),
        (lambda d: d.__setitem__("policy_mode", ["explicit"]), "RULE_SCHEMA_VALUE", "$.policy_mode"),
        (lambda d: d.__setitem__("schema_version", ["0.1.0"]), "RULE_SCHEMA_VALUE", "$.schema_version"),
        (lambda d: d["critical_path_modules"][0].__setitem__("zero_comment_approval_rate", True), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0].zero_comment_approval_rate"),
        (lambda d: d["critical_path_modules"][0].__setitem__("median_last_push_to_approval_min", True), "RULE_SCHEMA_TYPE", "$.critical_path_modules[0].median_last_push_to_approval_min"),
    ],
)
def test_schema_violations_report_rule_and_path_only(tmp_path, capsys, mutate, rule, path):
    payload = valid_export()
    mutate(payload)
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 2
    assert run_verify.err == f"[FIRMSAFE-VERIFY-FAIL] rule={rule} path={path}\n"
    assert run_verify.out == ""
    assert not target.exists()


@pytest.mark.parametrize(
    "bad_path",
    [
        "/services/billing",
        "services/billing/",
        "services//billing",
        "services/**",
        "services/bi?lling",
        "services/bi*lling",
        "",
        "a" * 257,
    ],
)
def test_module_path_must_be_a_plain_directory_path(tmp_path, capsys, bad_path):
    payload = valid_export()
    payload["critical_path_modules"][1]["module_path"] = bad_path
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 2
    assert run_verify.err == (
        "[FIRMSAFE-VERIFY-FAIL] rule=RULE_SCHEMA_VALUE path=$.critical_path_modules[1].module_path\n"
    )


def test_module_path_with_allowed_punctuation_passes(tmp_path, capsys):
    payload = valid_export()
    payload["critical_path_modules"][1]["module_path"] = "services/a|b"
    payload["critical_path_modules"][2]["module_path"] = "pkg/name.with-dots_1/tick`x`<y>&z"
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 0, run_verify.err


def test_npm_scope_folders_inside_a_path_pass_but_a_leading_scope_fails(tmp_path, capsys):
    payload = valid_export()
    payload["critical_path_modules"][1]["module_path"] = "packages/@acme/core/billing"
    payload["critical_path_modules"][2]["module_path"] = "apps/@scope/ui/ledger"
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 0, run_verify.err

    payload["critical_path_modules"][1]["module_path"] = "@acme/core"
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 2
    assert run_verify.err == (
        "[FIRMSAFE-VERIFY-FAIL] rule=RULE_FORBIDDEN_HANDLE path=$.critical_path_modules[1].module_path\n"
    )


# --- Route placeholders in a module path -----------------------------------

ROUTE_FOLDER = (
    "www/apps/api-reference/specs/store/code_samples/JavaScript/"
    "store_payment-collections_{id}_payment-sessions_{session_id}"
)


def test_route_placeholders_in_a_module_path_pass(tmp_path, capsys):
    payload = valid_export()
    payload["critical_path_modules"][1]["module_path"] = ROUTE_FOLDER
    payload["critical_path_modules"][2]["module_path"] = "docs/routes/{...slug}/{a.b-c}/{_}"
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 0, run_verify.err
    assert target.exists()


CODE = "RULE_FORBIDDEN_DIFF_OR_CODE"


@pytest.mark.parametrize(
    "path, rule",
    [
        ("docs/{{id}}", CODE),  # nested
        ("docs/{id}}", CODE),  # unbalanced
        ("{{id}", CODE),
        ("docs/{}", CODE),  # empty
        ("docs/{ id }", CODE),  # spaced
        ('docs/{"a":1}', CODE),  # a JSON object
        ("docs/{'a': 1}", CODE),  # a dictionary
        ("docs/{a:1}", CODE),  # a key and a value
        ("docs/{a, b}", CODE),  # a list of names
        ("docs/{a;b}", CODE),  # a statement
        ("docs/{a b}", CODE),  # words
        ("docs/{if(x){y;}}", CODE),  # code
        ("docs/{id}/def foo():", CODE),  # code after the placeholder
        ("docs/{id};", CODE),  # a semicolon after the placeholder
        ("docs/{id}@@ -1,2 +1,2 @@", CODE),  # a diff hunk after the placeholder
        ("docs/def {id} foo(", CODE),  # a marker that shows only once the placeholder is taken out
        ("docs/diff --{id}git", CODE),
        ("docs/class {id}Foo:", CODE),
        ("docs/{" + "a" * 65 + "}", CODE),  # too long for a placeholder name
        ("docs/{" + "a1" * 20 + "}", "RULE_FORBIDDEN_HEX_DIGEST"),  # a 40-character digest inside the braces
        ("docs/{x}/" + "b" * 64, "RULE_FORBIDDEN_HEX_DIGEST"),  # a 64-character digest after the placeholder
        ("docs/{x}/alice@example.com", "RULE_FORBIDDEN_EMAIL"),  # an email address after the placeholder
        ("docs/{x}/team @someone", "RULE_FORBIDDEN_HANDLE"),  # a handle after the placeholder
        ("docs/{class} Foo:", CODE),  # a code marker whose keyword is a placeholder name
        ("docs/{def} foo():", CODE),
        ("docs/{function} bar():", CODE),
        ("docs/{SELECT} a FROM b", CODE),
        ("docs/{cl}{ass} Foo:", CODE),  # a code marker split over two placeholders
        ("docs/{" + "a" * 20 + "}{" + "f" * 20 + "}", "RULE_FORBIDDEN_HEX_DIGEST"),  # a digest split over two placeholders
        ("docs/{x} alice@{example.com}", "RULE_FORBIDDEN_EMAIL"),  # an address whose domain is a placeholder
        ("docs/{x} team @{someone}", "RULE_FORBIDDEN_HANDLE"),  # a handle whose name is a placeholder
        ("docs/{x}/line\nbreak", "RULE_CONTROL_CHAR"),
    ],
)
def test_any_other_brace_or_code_in_a_module_path_still_fails(tmp_path, capsys, path, rule):
    payload = valid_export()
    payload["critical_path_modules"][1]["module_path"] = path
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 2
    assert "alice@example.com" not in run_verify.err and "someone" not in run_verify.err
    assert run_verify.err == (
        f"[FIRMSAFE-VERIFY-FAIL] rule={rule} path=$.critical_path_modules[1].module_path\n"
    )
    assert not target.exists()


def test_a_brace_is_code_everywhere_except_in_a_module_path(tmp_path, capsys):
    cases = [
        (lambda d: d["critical_path_modules"][0].__setitem__("status", "{REPORTED}"), "$.critical_path_modules[0].status"),
        (lambda d: d["critical_path_modules"][0].__setitem__("risk_flag", "HIGH{REVIEW_COMPRESSION}"), "$.critical_path_modules[0].risk_flag"),
        (lambda d: d.__setitem__("policy_mode", "heuristic{id}"), "$.policy_mode"),
        (lambda d: d["critical_path_modules"][1].__setitem__("module_path", ["docs/{id}"]), "$.critical_path_modules[1].module_path[0]"),
        # A module object nested one level deeper is not a module, whatever key it holds.
        (lambda d: d["critical_path_modules"].__setitem__(1, [{"module_path": "docs/{id}"}]), "$.critical_path_modules[1][0].module_path"),
        (lambda d: d["repo_overview"].__setitem__("docs/{id}", 1), "$.repo_overview.<unknown_key>"),
        (lambda d: d["critical_path_modules"][1].__setitem__("{id}", 1), "$.critical_path_modules[1].<unknown_key>"),
        (lambda d: d.__setitem__("docs/{id}", 1), "$.<unknown_key>"),
    ]
    for poison, path in cases:
        payload = valid_export()
        poison(payload)
        target = write(tmp_path, payload)
        assert run_verify(target, capsys) == 2
        assert run_verify.err == f"[FIRMSAFE-VERIFY-FAIL] rule=RULE_FORBIDDEN_DIFF_OR_CODE path={path}\n"


def test_a_module_path_with_placeholders_passes_the_whole_cli_scan(tmp_path, fake_github, monkeypatch, capsys):
    # A repository holds a documentation folder named after a route.
    fake_github.repository = {"default_branch": "main"}
    fake_github.tree = {"truncated": False, "tree": [
        {"path": f"{ROUTE_FOLDER}/curl.sh", "type": "blob"},
        *(f"docs/file{index}.md" for index in range(40)),
    ]}
    for index, author in enumerate(("a", "c", "d")):
        fake_github.prs[index + 1] = healthy_pr(index + 1, author, f"{ROUTE_FOLDER}/curl.sh")
    monkeypatch.chdir(tmp_path)
    code = cli.main(["scan", "--repo", "acme/shop", "--heuristic-critical-paths", "--days", "180"])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    payload = json.loads((tmp_path / "firmsafe-summary.json").read_text())
    module = next(m for m in payload["critical_path_modules"] if m["module_path"] == ROUTE_FOLDER)
    assert module["basis"] == "KEYWORD"
    assert ve.verify_json_bytes((tmp_path / "firmsafe-summary.json").read_bytes())
    # The path is escaped for the table like any other, and keeps its braces.
    assert ROUTE_FOLDER in (tmp_path / "firmsafe-report.md").read_text()


# --- verify_file and the standalone launcher --------------------------------


def test_missing_file_is_a_config_error(tmp_path, capsys):
    assert run_verify(tmp_path / "missing.json", capsys) == 3
    assert run_verify.err == "[FIRMSAFE-VERIFY-ERROR] export file could not be read\n"
    assert run_verify.out == ""


def test_directory_is_a_config_error(tmp_path, capsys):
    assert run_verify(tmp_path, capsys) == 3


def test_keep_on_fail_leaves_the_file(tmp_path, capsys):
    target = write(tmp_path, valid_export())
    target.write_text(json.dumps(valid_export()).replace("13.8", '"13.8"'), encoding="utf-8")
    assert ve.verify_file(target, keep_on_fail=True) == 2
    captured = capsys.readouterr()
    assert captured.err == "[FIRMSAFE-VERIFY-FAIL] rule=RULE_SCHEMA_TYPE path=$.repo_overview.critical_path_pr_share_pct\n"
    assert "alice" not in captured.err + captured.out
    assert target.exists()


def test_main_exit_codes(tmp_path, capsys):
    target = write(tmp_path, valid_export())
    assert ve.main([str(target)]) == 0
    capsys.readouterr()
    assert ve.main([str(target), "--keep-on-fail"]) == 0
    with pytest.raises(SystemExit) as exited:
        ve.main([])
    assert exited.value.code == 3
    with pytest.raises(SystemExit) as exited:
        ve.main([str(target), "--bogus"])
    assert exited.value.code == 3
    with pytest.raises(SystemExit) as exited:
        ve.main(["--help"])
    assert exited.value.code == 0
    capsys.readouterr()
    assert ve.main([str(tmp_path / "missing.json")]) == 3


def test_bad_arguments_never_echo_the_argument(tmp_path, capsys):
    secret = "alice@example.com"
    for argv in ([secret], [str(tmp_path / "x.json"), secret], [f"--{secret}"]):
        try:
            code = ve.main(argv)
        except SystemExit as exited:
            code = exited.code
        assert code == 3
        captured = capsys.readouterr()
        assert "alice" not in captured.out + captured.err
        assert captured.out == ""
        assert "usage:" in captured.err or captured.err.startswith("[FIRMSAFE-VERIFY-ERROR]")


def test_standalone_launcher_help_and_failure(tmp_path):
    script = REPO_ROOT / "scripts" / "verify_export.py"
    helped = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True, check=False)
    assert helped.returncode == 0
    assert "--keep-on-fail" in helped.stdout

    target = write(tmp_path, valid_export())
    bad = json.dumps(valid_export()).replace('"window_days": 90', f'"{STOCK_SECRET}": 1, "window_days": 90')
    target.write_text(bad, encoding="utf-8")
    failed = subprocess.run(
        [sys.executable, "-S", str(script), str(target)], capture_output=True, text=True, check=False
    )
    assert failed.returncode == 2
    assert failed.stderr.strip() == "[FIRMSAFE-VERIFY-FAIL] rule=RULE_SCHEMA_KEYS path=$.<unknown_key>"
    assert failed.stdout == "" and STOCK_SECRET not in failed.stderr + failed.stdout
    assert not target.exists()


def test_verifier_constants(tmp_path):
    assert ve.VERIFIER_VERSION == "0.2.0"
    assert (ve.EXIT_OK, ve.EXIT_VERIFY_FAIL, ve.EXIT_CONFIG_ERROR) == (0, 2, 3)
    assert ve.UNKNOWN_KEY == "<unknown_key>"
    assert ve.main([str(tmp_path / "definitely-missing.json")]) == 3


def test_forbidden_rule_regexes():
    assert {rule for rule, _ in ve._FORBIDDEN_RULES} == {
        ve.RULE_CONTROL_CHAR, ve.RULE_FORBIDDEN_EMAIL, ve.RULE_FORBIDDEN_HANDLE,
        ve.RULE_FORBIDDEN_HEX_DIGEST, ve.RULE_FORBIDDEN_DIFF_OR_CODE,
    }
    assert not any(pattern.search("services/billing") for _, pattern in ve._FORBIDDEN_RULES)
    assert not any(pattern.search("2027-01-18T09:00:00Z") for _, pattern in ve._FORBIDDEN_RULES)
    assert not any(pattern.search("MODERATE_REVIEW_COMPRESSION") for _, pattern in ve._FORBIDDEN_RULES)
    samples = {
        ve.RULE_CONTROL_CHAR: ["a\nb", "a\rb"],
        ve.RULE_FORBIDDEN_EMAIL: ["alice@example.com", "a.b+c@sub.example.co"],
        ve.RULE_FORBIDDEN_HANDLE: ["@alice", "thanks @bob_1", "x @cd"],
        ve.RULE_FORBIDDEN_HEX_DIGEST: ["a1" * 20, "0" * 64, "x" + "F" * 40 + "y"],
        ve.RULE_FORBIDDEN_DIFF_OR_CODE: ["@@ -1,2 +1,2 @@", "+++ b/x.py", "--- a/x.py", "diff --git a b",
                                        "def foo():", "function bar ()", "class Foo:", "class Bar(", "class Baz ",
                                        "SELECT a, b FROM t", "a;b", "a{", "}"],
    }
    by_rule = dict(ve._FORBIDDEN_RULES)
    for rule, hits in samples.items():
        for hit in hits:
            assert by_rule[rule].search(hit), (rule, hit)
    handle = dict(ve._FORBIDDEN_RULES)[ve.RULE_FORBIDDEN_HANDLE]
    # The exact pattern from SPEC.md: only a start of string or whitespace may precede the handle.
    assert handle.pattern == r"(?:^|\s)@[A-Za-z0-9_-]{2,}"
    for path in ("services/billing", "packages/@acme/core", "first.last@example.co.uk", "team@github.com"):
        assert not handle.search(path), path


def test_failure_repr_never_holds_more_than_rule_and_path():
    failure = ve.VerificationFailure("RULE_SCHEMA_KEYS", "$.critical_path_modules[0].<unknown_key>")
    assert vars(failure) == {}  # slots only
    assert failure.__slots__ == ("rule", "path")
    with pytest.raises(TypeError):
        ve.VerificationFailure("not a rule", "$")


def test_readme_summary_example_passes_verification():
    """The published example stays a valid export."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    start = readme.index("```json\n", readme.index("`firmsafe-summary.json` contains")) + len("```json\n")
    example = readme[start : readme.index("```", start)]
    assert ve.verify_json_bytes(example.encode("utf-8"))


def test_huge_integers_fail_cleanly(tmp_path, capsys):
    payload = valid_export()
    payload["repo_overview"]["critical_path_pr_share_pct"] = 10 ** 400
    target = write(tmp_path, payload)
    assert run_verify(target, capsys) == 2
    assert run_verify.err == (
        "[FIRMSAFE-VERIFY-FAIL] rule=RULE_SCHEMA_VALUE path=$.repo_overview.critical_path_pr_share_pct\n"
    )
    assert not target.exists()


# --- Markdown report, CLI exit codes, Action -----------------------------------

import yaml

from firmsafe import cli, report
from test_ingest_github import (
    NOW,
    DrippingResponse,
    FakeGitHub,
    api_file,
    api_pr,
)

POLICY_TEXT = """---
spec_version: "0.1"
policy_owner: "team"
window_days: 90
critical_paths:
  - "services/billing/**"
---
# policy
"""

HEALTHY_BODY = "Please rename this function and add a test for the empty cart case."


def healthy_pr(number: int, author: str, path: str | None = None) -> dict:
    """A large billing pull request with comments, a considered approval and no pairing."""
    from datetime import timedelta

    path = path or f"services/billing/{number}/a.py"
    merged = NOW - timedelta(days=number)
    return api_pr(
        number,
        author=author,
        merged=merged,
        files=[api_file(path, 150, 150)],
        reviews=[
            {
                "user": {"login": f"rev{number}", "type": "User"},
                "state": "APPROVED",
                "submitted_at": merged.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "body": "",
            }
        ],
        comments=[
            {
                "user": {"login": f"rev{number}", "type": "User"},
                "created_at": (merged - timedelta(minutes=90)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "body": HEALTHY_BODY,
            }
        ],
    )


def rubber_stamp_pr(number: int, author: str, path: str | None = None) -> dict:
    from datetime import timedelta

    path = path or f"services/billing/{number}/a.py"
    merged = NOW - timedelta(days=number)
    return api_pr(
        number,
        author=author,
        merged=merged,
        files=[api_file(path, 150, 150)],
        reviews=[
            {
                "user": {"login": f"rev{number}", "type": "User"},
                "state": "APPROVED",
                "submitted_at": (merged - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "body": "lgtm",
            }
        ],
    )


@pytest.fixture
def fake_github(monkeypatch) -> FakeGitHub:
    fake = FakeGitHub([])
    fake.install(monkeypatch)
    return fake


def run_cli(*argv, tmp_path, monkeypatch, env=None):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_API_URL", raising=False)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    for key, value in (env or {}).items():
        monkeypatch.setenv(key, value)
    return cli.main([argv[0], "--repo", "acme/shop", *argv[1:]])


def scan(tmp_path, fake_github, monkeypatch, capsys, *extra, policy=POLICY_TEXT, env=None):
    if policy is not None:
        (tmp_path / "COGNITIVE.md").write_text(policy, encoding="utf-8")
    code = run_cli("scan", *extra, tmp_path=tmp_path, monkeypatch=monkeypatch, env=env)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# --- Markdown report ----------------------------------------------------------


def test_escape_md_cell_follows_the_spec():
    assert report.escape_md_cell("services/a|b") == "services/a\\|b"
    assert report.escape_md_cell("`tick`") == "`\\`tick`\\`"
    assert report.escape_md_cell("a\\b") == "a\\\\b"
    assert report.escape_md_cell("<script>x</script>") == "&lt;script&gt;x&lt;/script&gt;"
    assert report.escape_md_cell("a\r\nb\nc") == "abc"
    assert report.escape_md_cell("services/billing_1.2-x") == "services/billing_1.2-x"


def test_markdown_shows_the_basis_next_to_the_path_and_explains_it():
    summary = valid_export()
    text = report.render_markdown(summary)
    assert "| services/billing | COGNITIVE.md | Reported |" in text
    assert "| 9 | 4 | 44.4% |" in text
    assert "Copied PRs folded" in text
    assert "| services/payments/ledger | CODEOWNERS |" in text
    assert "| db | File tree |" in text
    for label in ("COGNITIVE.md", "CODEOWNERS", "Branch rule", "File tree", "Folder keyword"):
        assert f"- **{label}**:" in text
    assert "Folder keyword" in text.split("**What the Found by column means.**")[1].split("## Critical code path")[0]
    assert "least reliable" in text
    assert report.DISCLOSURE in text
    assert report.SOC2_ACTIVE_COLUMN in text and report.SOC2_PROPOSED_COLUMN in text
    assert "does not make an organization compliant" in text
    assert "AI-Outage Blackout Drill" in text and "- services/billing" in text


def test_markdown_without_high_risk_modules_asks_for_no_drill():
    summary = valid_export()
    summary["critical_path_modules"] = [m for m in summary["critical_path_modules"] if m["status"] != "REPORTED"]
    text = report.render_markdown(summary)
    assert "no drill is required" in text
    assert "No numbers are shown for this module." in text
    assert "fewer than 3 distinct people" in text and "fewer than 3 large critical code path pull requests" in text


def test_markdown_escapes_module_paths_and_explains_an_empty_scan():
    summary = valid_export()
    summary["critical_path_modules"] = [
        {**summary["critical_path_modules"][0], "module_path": "services/a|b<script>"},
        {"module_path": "`tick`", "status": "SUPPRESSED_LOW_SAMPLE", "basis": "KEYWORD"},
    ]
    text = report.render_markdown(summary)
    assert "| services/a\\|b&lt;script&gt; |" in text
    assert "`\\`tick`\\`" in text
    assert "<script>" not in text and "| `tick` |" not in text
    for line in text.splitlines():
        if line.startswith("| services/a"):
            assert line.count("|") - line.count("\\|") == 11  # 10 columns
    render_empty = report.render_markdown({**summary, "critical_path_modules": []})
    assert "No critical code path module was touched" in render_empty and "no drill is required" in render_empty


def test_build_summary_produces_an_export_that_verifies(fake_github, monkeypatch, tmp_path):
    for index, author in enumerate(("a", "c", "d")):
        fake_github.prs[index + 1] = healthy_pr(index + 1, author)
    from firmsafe.metrics import compute_module_reports
    from firmsafe.ingest_github import GitHubClient
    from firmsafe.policy import load_policy

    (tmp_path / "COGNITIVE.md").write_text(POLICY_TEXT, encoding="utf-8")
    policy = load_policy(tmp_path / "COGNITIVE.md")
    result = GitHubClient(base_url="https://api.example.test", token="t0k").scan("acme/shop", policy, now=NOW)
    reports = compute_module_reports(result.records, result.policy, result.metrics_cutoff, result.privacy_cutoff)
    summary = report.build_summary(result, reports, generated_at=NOW)
    assert set(summary) == ve.ROOT_KEYS
    assert summary["generated_at_utc"] == "2026-10-05T12:00:00Z"
    assert summary["window_days"] == 90 and summary["policy_mode"] == "explicit"
    assert summary["privacy_policy"] == {"min_contributors_k": 3, "min_large_prs_n": 3, "contributor_window_days": 180}
    assert summary["critical_path_modules"] == [
        {
            "module_path": "services/billing",
            "status": "REPORTED",
            "basis": "COGNITIVE_MD",
            "large_critical_path_pr_count": 3,
            "folded_duplicate_pr_count": 0,
            "zero_comment_approval_rate": 0.0,
            "fast_uncommented_approval_rate": 0.0,
            "median_last_push_to_approval_min": None,  # no commit precedes the approvals in the fixture
            "post_first_review_commit_ratio": 0.0,
            "risk_flag": "HIGH_REVIEW_COMPRESSION",
        }
    ]
    report.write_json(tmp_path / "summary.json", summary)
    assert ve.verify_file(tmp_path / "summary.json") == 0
    text = report.render_markdown(summary)
    dumped = (tmp_path / "summary.json").read_text() + text
    assert "rev1" not in dumped and HEALTHY_BODY not in dumped  # logins and review text never reach a file


# --- CLI exit codes -----------------------------------------------------------


def install_healthy(fake_github):
    for index, author in enumerate(("a", "c", "d")):
        fake_github.prs[index + 1] = healthy_pr(index + 1, author)


def test_scan_exit_0_writes_verified_json_and_markdown(tmp_path, fake_github, monkeypatch, capsys):
    install_healthy(fake_github)
    code, out, err = scan(tmp_path, fake_github, monkeypatch, capsys)
    assert code == 0
    summary = tmp_path / "firmsafe-summary.json"
    markdown = tmp_path / "firmsafe-report.md"
    assert summary.exists() and markdown.exists()
    assert ve.verify_json_bytes(summary.read_bytes()) == hashlib.sha256(summary.read_bytes()).hexdigest()
    assert out.startswith("[FIRMSAFE-VERIFY-PASS] verifier=0.2.0 sha256=")
    assert err == ""
    text = markdown.read_text()
    assert "| services/billing | COGNITIVE.md | Reported |" in text
    row = next(line for line in text.splitlines() if line.startswith("| services/billing"))
    assert "HIGH_REVIEW_COMPRESSION" not in row  # the flag is shown in plain words
    assert row.endswith("| High review compression |")
    payload = json.loads(summary.read_text())
    assert payload["window_days"] == 90 and payload["repo_overview"]["critical_path_merged_prs"] == 3
    assert payload["critical_path_modules"][0]["folded_duplicate_pr_count"] == 0
    assert "| 3 | 0 |" in text


def test_scan_exit_1_only_with_fail_on_high_risk(tmp_path, fake_github, monkeypatch, capsys):
    for index, author in enumerate(("a", "c", "d")):
        fake_github.prs[index + 1] = rubber_stamp_pr(index + 1, author)
    code, out, err = scan(tmp_path, fake_github, monkeypatch, capsys)
    assert code == 0
    code, out, err = scan(tmp_path, fake_github, monkeypatch, capsys, "--fail-on-high-risk")
    assert code == 1
    # The scan and the verification succeeded; both files exist.
    assert (tmp_path / "firmsafe-summary.json").exists() and (tmp_path / "firmsafe-report.md").exists()
    assert out.startswith("[FIRMSAFE-VERIFY-PASS]")


def test_scan_exit_0_with_fail_on_high_risk_when_no_module_is_high(tmp_path, fake_github, monkeypatch, capsys):
    install_healthy(fake_github)
    # Make the module healthy: post-review commits on every pull request.
    for number in (1, 2, 3):
        pr = fake_github.prs[number]
        merged = pr["merged_at"]
        pr["commits"] = [
            {"parents": [{}], "commit": {"author": {"date": merged}, "committer": {"date": merged}}},
            {"parents": [{}], "commit": {"author": {"date": "2026-10-04T00:00:00Z"}, "committer": {"date": "2026-10-04T00:00:00Z"}}},
        ]
    fake_github.prs[1]["comments"][0]["created_at"] = "2026-10-01T00:00:00Z"
    fake_github.prs[2]["comments"][0]["created_at"] = "2026-10-02T00:00:00Z"
    fake_github.prs[3]["comments"][0]["created_at"] = "2026-10-03T00:00:00Z"
    code, out, err = scan(tmp_path, fake_github, monkeypatch, capsys, "--fail-on-high-risk")
    assert code == 0, (out, err)
    summary = json.loads((tmp_path / "firmsafe-summary.json").read_text())
    assert summary["critical_path_modules"][0]["risk_flag"] == "HEALTHY_OVERSIGHT"


def test_scan_exit_2_when_the_export_fails_verification(tmp_path, fake_github, monkeypatch, capsys):
    # A critical code path module directly inside an npm scope folder at the repository root keeps its real
    # path, and that path fails the handle rule. The export is removed and no report is written.
    for index, author in enumerate(("a", "c", "d")):
        fake_github.prs[index + 1] = healthy_pr(index + 1, author, "@scope/billing/charge.py")
    code, out, err = scan(tmp_path, fake_github, monkeypatch, capsys, "--heuristic-critical-paths", policy=None)
    assert code == 2  # the failure line names the rule and the location, never the path
    assert out == ""
    assert err.endswith(
        "[FIRMSAFE-VERIFY-FAIL] rule=RULE_FORBIDDEN_HANDLE path=$.critical_path_modules[0].module_path\n"
    )
    assert not (tmp_path / "firmsafe-summary.json").exists()
    assert not (tmp_path / "firmsafe-report.md").exists()


@pytest.mark.parametrize(
    "argv",
    [
        ["scan"],
        ["scan", "--days", "0"],
        ["scan", "--days", "367"],
        ["scan", "--days", "ninety"],
        ["scan", "--max-api-requests", "0"],
        ["scan", "--max-api-requests", "many"],
        ["scan", "--policy", "missing-file"],
        [],
        ["no-such-command"],
        ["verify-export"],
    ],
)
def test_exit_3_for_invalid_flags_or_a_missing_policy(tmp_path, fake_github, monkeypatch, capsys, argv):
    install_healthy(fake_github)
    monkeypatch.chdir(tmp_path)  # no COGNITIVE.md here
    (tmp_path / "COGNITIVE.md").write_text(POLICY_TEXT, encoding="utf-8")
    if argv == ["scan"]:
        (tmp_path / "COGNITIVE.md").unlink()
    try:
        code = cli.main([*argv, "--repo", "acme/shop"]) if argv and argv[0] == "scan" else cli.main(argv)
    except SystemExit as exited:
        code = exited.code
    assert code == 3
    assert not (tmp_path / "firmsafe-summary.json").exists()
    assert fake_github.calls == [] or not any("pulls" in p for p in fake_github.paths())


def test_exit_3_for_an_invalid_policy(tmp_path, fake_github, monkeypatch, capsys):
    install_healthy(fake_github)
    bad = POLICY_TEXT.replace("window_days: 90", "window_days: 90\nprivacy:\n  min_large_prs_n: 2")
    code, out, err = scan(tmp_path, fake_github, monkeypatch, capsys, policy=bad)
    assert code == 3
    assert err.startswith("[FIRMSAFE-CONFIG] policy COGNITIVE.md could not be used:")
    assert "min_large_prs_n" in err
    assert fake_github.calls == []


@pytest.mark.parametrize(
    "case",
    ["no-repo", "bad-repo", "bad-api-url", "unreadable-out-dir", "invalid-token"],
)
def test_exit_3_for_bad_environment_or_output_paths(tmp_path, fake_github, monkeypatch, capsys, case):
    install_healthy(fake_github)
    env = {}
    extra = []
    if case == "bad-api-url":
        env["GITHUB_API_URL"] = "ftp://api.example.test"
    elif case == "invalid-token":
        env["GITHUB_TOKEN"] = "abc\r\nX-Injected: 1"
    elif case == "bad-repo":
        extra = ["--repo", "acme"]
    elif case == "unreadable-out-dir":
        extra = ["--out-json", "/proc/no-such-dir/summary.json"]
    (tmp_path / "COGNITIVE.md").write_text(POLICY_TEXT, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    for key in ("GITHUB_TOKEN", "GITHUB_API_URL", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    argv = ["scan", *extra] if extra or case == "no-repo" else ["scan", "--repo", "acme/shop"]
    code = cli.main(argv)
    captured = capsys.readouterr()
    assert code == 3, case
    assert captured.err.startswith("[FIRMSAFE-CONFIG]"), case
    assert "Injected" not in captured.err + captured.out


@pytest.mark.parametrize("case", ["rate-limit", "http-403", "budget", "slow-response"])
def test_exit_4_for_api_and_budget_errors(tmp_path, fake_github, monkeypatch, capsys, case):
    install_healthy(fake_github)
    extra = []
    slow_message = ""
    if case == "rate-limit":
        # The headers of the scan's own requests report too little quota.
        fake_github.set_quota(10)
    elif case == "http-403":
        fake_github.fail = {"/repos/acme/shop/pulls": 403}
    elif case == "budget":
        extra = ["--max-api-requests", "3"]
    else:
        # A response that arrives a few bytes at a time for longer than the total time limit.
        clock = [0.0]
        monkeypatch.setattr(ingest_github, "monotonic", lambda: clock[0])
        made = []

        def trickling(request, timeout=None):
            response = DrippingResponse({}, request.full_url, clock, seconds_per_read=1.0, drip=1)  # one byte a second
            response._body = json.dumps({"resources": {"core": {"remaining": 5000}}}).encode()
            made.append(response)
            return response

        monkeypatch.setattr(
            urllib.request.OpenerDirector, "open", lambda opener, request, data=None, timeout=None: trickling(request)
        )
        slow_message = ingest_github.SLOW_RESPONSE_MESSAGE
    code, out, err = scan(tmp_path, fake_github, monkeypatch, capsys, *extra)
    assert code == 4
    assert out == ""
    # A long scan may have warned first; the abort is the last line.
    assert err.strip().splitlines()[-1].startswith("[FIRMSAFE-API] ")
    assert err.startswith("[FIRMSAFE-API] ") or err.startswith("[FIRMSAFE-QUOTA] ")
    if slow_message:
        # Fixed text only, one request, and the scan stopped before any export was written.
        assert err.strip() == f"[FIRMSAFE-API] {slow_message}"
        assert len(made) == 1
        assert made[0]._body != b""
    assert "t0k" not in err and "SECRET" not in err
    assert not (tmp_path / "firmsafe-summary.json").exists()
    assert not (tmp_path / "firmsafe-report.md").exists()


def test_heuristic_critical_paths_scans_without_a_policy(tmp_path, fake_github, monkeypatch, capsys):
    for index, author in enumerate(("a", "c", "d")):
        fake_github.prs[index + 1] = healthy_pr(index + 1, author)
    monkeypatch.chdir(tmp_path)
    code = cli.main(["scan", "--repo", "acme/shop", "--heuristic-critical-paths", "--days", "30"])
    captured = capsys.readouterr()
    assert code == 0
    assert "scanning with built-in patterns because --heuristic-critical-paths is set" in captured.err
    payload = json.loads((tmp_path / "firmsafe-summary.json").read_text())
    assert payload["policy_mode"] == "heuristic" and payload["window_days"] == 30
    assert payload["privacy_policy"]["contributor_window_days"] == 180
    assert payload["critical_path_modules"][0]["basis"] == "KEYWORD"
    assert "| services/billing | Folder keyword |" in (tmp_path / "firmsafe-report.md").read_text()


def test_heuristic_critical_paths_falls_back_when_the_policy_is_missing_or_invalid(tmp_path, fake_github, monkeypatch, capsys):
    install_healthy(fake_github)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/shop")
    code = cli.main(["scan", "--heuristic-critical-paths"])
    captured = capsys.readouterr()
    assert code == 0
    assert "could not be used" in captured.err and "--heuristic-critical-paths is set" in captured.err
    (tmp_path / "COGNITIVE.md").write_text("---\nspec_version: [broken\n---\n", encoding="utf-8")
    capsys.readouterr()
    code = cli.main(["scan", "--heuristic-critical-paths"])
    captured = capsys.readouterr()
    assert code == 0
    assert "policy COGNITIVE.md could not be used" in captured.err
    assert json.loads((tmp_path / "firmsafe-summary.json").read_text())["policy_mode"] == "heuristic"


def test_a_scan_that_may_not_fit_its_budget_warns_first_and_still_writes_a_verified_export(
    tmp_path, fake_github, monkeypatch, capsys
):
    # Nine pull requests need between 9 and 45 requests after the listing; 29 are left.
    for index, author in enumerate("abcdefghi"):
        fake_github.prs[index + 1] = healthy_pr(index + 1, author, f"docs/page{index}.md")
    for index, author in enumerate(("a", "c", "d")):
        fake_github.prs[index + 10] = healthy_pr(index + 10, author, f"services/billing/{index}.py")
    code, out, err = scan(tmp_path, fake_github, monkeypatch, capsys, "--max-api-requests", "30")
    assert code == 0, err
    lines = err.strip().splitlines()
    assert lines[0] == (
        "[FIRMSAFE-QUOTA] This scan may not finish within its limits. 12 merged pull requests in the "
        "window need between 12 and 60 API requests. Only 29 requests are left in the request budget of 30. "
        "The scan stops with exit code 4 at the first limit reached. Raise --max-api-requests, or "
        "shorten the window with --days to need fewer requests."
    )
    assert len(lines) == 1
    assert ve.verify_json_bytes((tmp_path / "firmsafe-summary.json").read_bytes())
    assert (tmp_path / "firmsafe-report.md").exists()


def test_a_scan_that_fits_prints_no_quota_warning(tmp_path, fake_github, monkeypatch, capsys):
    install_healthy(fake_github)
    code, out, err = scan(tmp_path, fake_github, monkeypatch, capsys)
    assert code == 0 and err == ""


def test_days_override_and_policy_window(tmp_path, fake_github, monkeypatch, capsys):
    install_healthy(fake_github)
    code, *_ = scan(tmp_path, fake_github, monkeypatch, capsys, "--days", "180")
    assert code == 0
    payload = json.loads((tmp_path / "firmsafe-summary.json").read_text())
    assert payload["window_days"] == 180 and payload["privacy_policy"]["contributor_window_days"] == 180


def test_markdown_escapes_real_module_paths(tmp_path, fake_github, monkeypatch, capsys):
    policy = POLICY_TEXT.replace('"services/billing/**"', '"services/a|b/**"\n  - "`tick`/**"')
    for index, author in enumerate(("a", "c", "d")):
        fake_github.prs[index + 1] = healthy_pr(index + 1, author, f"services/a|b/{index}.py")
    code, out, err = scan(tmp_path, fake_github, monkeypatch, capsys, policy=policy)
    assert code == 0
    text = (tmp_path / "firmsafe-report.md").read_text()
    assert "| services/a\\|b |" in text
    assert "`\\`tick`\\`" in report.render_markdown(
        {**valid_export(), "critical_path_modules": [{"module_path": "`tick`", "status": "SUPPRESSED_LOW_SAMPLE", "basis": "KEYWORD"}]}
    )


def test_custom_output_paths(tmp_path, fake_github, monkeypatch, capsys):
    install_healthy(fake_github)
    code, *_ = scan(tmp_path, fake_github, monkeypatch, capsys, "--out-json", "out/a.json", "--out-md", "out/b.md")
    assert code == 0
    assert (tmp_path / "out" / "a.json").exists() and (tmp_path / "out" / "b.md").exists()


def test_verify_export_command(tmp_path, capsys):
    target = write(tmp_path, valid_export())
    assert cli.main(["verify-export", str(target)]) == 0
    capsys.readouterr()
    assert cli.main(["verify-export", str(tmp_path / "missing.json")]) == 3
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(valid_export()).replace('"window_days": 90', f'"{STOCK_SECRET}": 1, "window_days": 90'))
    assert cli.main(["verify-export", str(bad)]) == 2
    assert not bad.exists()
    bad.write_text("{")
    assert cli.main(["verify-export", str(bad), "--keep-on-fail"]) == 2
    assert bad.exists()


def test_init_policy(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["init-policy"]) == 0
    from firmsafe.policy import load_policy

    loaded = load_policy(tmp_path / "COGNITIVE.md")
    assert loaded.policy_owner == "platform-team"
    assert loaded.policy_mode == "explicit" and len(loaded.critical_path_rules) == 3
    assert cli.main(["init-policy"]) == 3  # never overwrite silently
    assert cli.main(["init-policy", "--force"]) == 0
    assert cli.main(["init-policy", "--output", str(tmp_path / "nope" / "p.md")]) == 3
    assert cli.main(["init-policy", "--output", str(tmp_path / "other.md")]) == 0
    assert (tmp_path / "other.md").exists()
    assert "#" in (tmp_path / "other.md").read_text()  # commented


def test_python_dash_m_and_console_script_work(tmp_path):
    for command in ([sys.executable, "-m", "firmsafe", "--help"], [sys.executable, "-m", "firmsafe", "scan", "--help"]):
        completed = subprocess.run(command, capture_output=True, text=True, check=False, cwd=tmp_path)
        assert completed.returncode == 0, completed.stderr
        assert "firmsafe" in completed.stdout
    completed = subprocess.run([sys.executable, "-m", "firmsafe"], capture_output=True, text=True, check=False, cwd=tmp_path)
    assert completed.returncode == 3


# --- GitHub Action and pinned requirements -------------------------------------


def test_action_inputs_are_the_twenty_documented_in_the_readme():
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    assert set(action["inputs"]) == {
        "github-token", "gitlab-token", "repo", "provider", "policy", "heuristic-critical-paths",
        "days", "max-api-requests", "out-json", "out-md", "fail-on-high-risk",
        "checkpoint-file", "mode", "authorize-diligence-export", "sbom",
        "push-receipt", "endpoint", "ledger-endpoint", "ledger-token", "render_html",
    }
    assert action["runs"]["using"] == "composite"
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    table = readme[readme.index("## GitHub Action reference"):]
    for name, spec in action["inputs"].items():
        assert f"| `{name}` |" in table
        assert str(spec["default"]) in table


def install_step(steps):
    return next(step for step in steps if "requirements-action.txt" in step.get("run", ""))


def test_action_installs_only_hash_pinned_pyyaml_and_verifies_separately():
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    steps = action["runs"]["steps"]
    install = steps[0]["run"]
    assert "--require-hashes --only-binary=:all: --no-deps" in install
    assert "requirements-action.txt" in install
    scan_step = next(step for step in steps if "python -m firmsafe scan" in step.get("run", ""))
    assert "${{ github.action_path }}/src" in scan_step["env"]["PYTHONPATH"]
    verify = next(step for step in steps if "scripts/verify_export.py" in step.get("run", ""))
    assert verify["if"] == "always()"
    assert "pip install" not in verify["run"]
    assert any(step.get("uses") == "actions/upload-artifact@v4" for step in steps)
    assert any("GITHUB_STEP_SUMMARY" in step.get("run", "") for step in steps)
    render = next(step for step in steps if "python -m firmsafe render" in step.get("run", ""))
    assert steps.index(render) == steps.index(verify) + 1
    assert steps[0] is install_step(steps)
    # No input is typed into a shell script: inputs arrive through the environment only.
    for step in steps:
        assert "${{ inputs." not in step.get("run", "")
        assert "${{ github.event" not in yaml.safe_dump(step)


# Digests of PyYAML 6.0.2 taken from https://pypi.org/pypi/PyYAML/6.0.2/json and confirmed by
# downloading each file and hashing it locally.
VERIFIED_PYYAML_DIGESTS = {
    "PyYAML-6.0.2-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl":
        "3ad2a3decf9aaba3d29c8f537ac4b243e36bef957511b4766cb0057d32b0be85",
    "PyYAML-6.0.2-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl":
        "80bab7bfc629882493af4aa31a4cfa43a4c57c83813253626916b8c7ada83476",
    "PyYAML-6.0.2-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl":
        "70b189594dbe54f75ab3a1acec5f1e3faa7e8cf2f1e08d9b561cb41b845f69d5",
    "pyyaml-6.0.2.tar.gz": "d584d9ec91ad65861cc08d42e834324ef890a082e591037abe114850ff7bbc3e",
}


def test_action_renders_dashboard_after_verify_and_exposes_output():
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    render_input = action["inputs"]["render_html"]
    assert render_input["required"] is False
    assert render_input["default"] == "true"
    dashboard_output = action["outputs"]["dashboard_path"]
    assert "steps.render_dashboard.outputs.dashboard_path" in dashboard_output["value"]
    steps = action["runs"]["steps"]
    verify_index = next(
        index for index, step in enumerate(steps) if "scripts/verify_export.py" in step.get("run", "")
    )
    render = steps[verify_index + 1]
    assert render["id"] == "render_dashboard"
    assert "python -m firmsafe render" in render["run"]
    assert 'FIRMSAFE_DASHBOARD_PATH: firmsafe-dashboard.html' in yaml.safe_dump(render)
    assert render["env"]["FIRMSAFE_OUT_JSON"] == "${{ inputs.out-json }}"
    assert render["env"]["PYTHONPATH"] == "${{ github.action_path }}/src"
    assert "${{ inputs." not in render["run"]
    assert "inputs.render_html == 'true'" in render["if"]
    assert 'echo "dashboard_path=$FIRMSAFE_DASHBOARD_PATH" >> "$GITHUB_OUTPUT"' in render["run"]
    upload = next(step for step in steps if step.get("uses") == "actions/upload-artifact@v4")
    assert "firmsafe-dashboard.html" in upload["with"]["path"]


def test_action_publishes_the_report_whenever_the_export_was_verified():
    """The job summary and the upload run on a verified export, also when the job then fails on high risk."""
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    steps = {step["id"]: step for step in action["runs"]["steps"] if "id" in step}
    publish = [step for step in action["runs"]["steps"] if "GITHUB_STEP_SUMMARY" in step.get("run", "")]
    upload = [step for step in action["runs"]["steps"] if step.get("uses") == "actions/upload-artifact@v4"]
    assert len(publish) == 1 and len(upload) == 1
    condition = publish[0]["if"]
    assert upload[0]["if"] == condition
    # The condition is evaluated the way GitHub Actions evaluates it, for each combination of outcomes.
    allowed = {
        ("success", "success", "0"): True,  # clean scan
        ("success", "success", "1"): True,  # high risk with fail-on-high-risk: the job fails, the report is published
        ("failure", "failure", "4"): False,  # no export was written; the verification step fails the job
        ("failure", "failure", "3"): False,  # no export was written
        ("success", "failure", "0"): False,  # the export failed verification: nothing is published
        ("failure", "success", "3"): False,  # the summary file was not written
    }
    for (scan_outcome, verify_outcome, exit_code), expected in allowed.items():
        scan = SimpleNamespace(outcome=scan_outcome, outputs=SimpleNamespace(exit_code=exit_code))
        verify = SimpleNamespace(outcome=verify_outcome)
        scope = {"always": lambda: True, "steps": SimpleNamespace(scan=scan, verify=verify)}
        # The expression has the same meaning in Python once the two GitHub operators are translated.
        python_expression = condition.replace("always()", "always").replace("&&", " and ").replace("||", " or ")
        assert bool(eval(python_expression, {"__builtins__": {}}, scope)) is expected, (scan_outcome, verify_outcome, exit_code)
    assert steps["verify"]["if"] == "always()"
    # The scan step keeps its exit code for those conditions and still fails with it.
    script = steps["scan"]["run"]
    assert 'echo "exit_code=$scan_exit" >> "$GITHUB_OUTPUT"' in script
    assert script.rstrip().endswith('exit "$scan_exit"')


@pytest.mark.parametrize("code", [0, 1, 2, 3, 4])
def test_action_scan_step_reports_and_returns_its_exit_code(tmp_path, code):
    """Run the scan step's shell with a stand-in for firmsafe that exits with ``code``."""
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    script = next(step for step in action["runs"]["steps"] if "python -m firmsafe scan" in step.get("run", ""))["run"]
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "python").write_text(f'#!/bin/sh\necho "scan ran"\nexit {code}\n')
    (stub / "python").chmod(0o755)
    output = tmp_path / "output.txt"
    settings = {
        "PATH": f"{stub}:{os.environ['PATH']}",
        "GITHUB_OUTPUT": str(output),
        "FIRMSAFE_REPO": "acme/shop",
        "FIRMSAFE_POLICY": "COGNITIVE.md",
        "FIRMSAFE_HEURISTIC": "false",
        "FIRMSAFE_DAYS": "90",
        "FIRMSAFE_MAX_API_REQUESTS": "800",
        "FIRMSAFE_OUT_JSON": "firmsafe-summary.json",
        "FIRMSAFE_OUT_MD": "firmsafe-report.md",
        "FIRMSAFE_FAIL_ON_HIGH_RISK": "true",
    }
    # GitHub Actions runs composite bash steps with `bash -eo pipefail`.
    completed = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", script], cwd=tmp_path, env=settings, capture_output=True, text=True, check=False
    )
    assert completed.returncode == code
    assert output.read_text() == f"exit_code={code}\n"


def test_requirements_action_pins_pyyaml_with_real_hashes():
    text = (REPO_ROOT / "requirements-action.txt").read_text(encoding="utf-8")
    # Parse as pip does: a comment line is dropped, and inside a continued requirement
    # anything after "#" is dropped before the continuation is joined.
    requirement = ""
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        code = line.split("#")[0].rstrip()
        assert "#" not in line, "pip drops text after '#' inside a continued requirement"
        requirement += code + "\n"
    codes = requirement.splitlines()
    assert all(code.endswith("\\") for code in codes[:-1]), "every line but the last must continue"
    assert not codes[-1].endswith("\\")
    requirement = requirement.replace("\\\n", " ").strip()
    assert requirement.startswith("PyYAML==6.0.2 ")
    assert "PyYAML" not in requirement[len("PyYAML==6.0.2"):]
    hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})(?: |$)", requirement)
    assert len(hashes) == len(set(hashes)) >= 50
    assert set(VERIFIED_PYYAML_DIGESTS.values()) <= set(hashes)
    assert all(len(digest) == 64 for digest in hashes)
    assert "http" not in requirement and "git+" not in requirement
    assert "pypi.org/pypi/PyYAML/6.0.2/json" in text  # the digests' documented source


def test_python_dash_m_entry_point_in_process(monkeypatch, tmp_path):
    import runpy

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["firmsafe"])
    with pytest.raises(SystemExit) as exited:
        runpy.run_module("firmsafe", run_name="__main__")
    assert exited.value.code == 3
