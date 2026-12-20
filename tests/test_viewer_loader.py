"""Viewer loader: v0.1/v0.2 normalization, directory loading and verifier gate."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from firmsafe import verify_export as ve
from firmsafe.viewer import (
    BENCHMARK_REFERENCE,
    NOT_IN_SCHEMA_V01,
    ViewerLoadError,
    ViewerVerificationError,
    load_bundle,
    normalize_receipt,
)
from firmsafe.viewer import loader as viewer_loader


def v01_receipt() -> dict:
    return {
        "schema_version": "0.1.0",
        "generated_at_utc": "2026-09-19T12:00:00Z",
        "window_days": 90,
        "policy_mode": "explicit",
        "privacy_policy": {
            "min_contributors_k": 3,
            "min_large_prs_n": 3,
            "contributor_window_days": 180,
        },
        "repo_overview": {
            "total_merged_prs_analyzed": 120,
            "bots_and_excluded_prs_skipped": 20,
            "critical_path_merged_prs": 24,
            "critical_path_pr_share_pct": 20.0,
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
            {
                "module_path": "services/payments",
                "status": "SUPPRESSED_K_ANONYMITY",
                "basis": "CODEOWNERS",
            },
        ],
    }


def v02_receipt() -> dict:
    return {
        "schema_version": "0.2.0",
        "generated_at_utc": "2026-10-19T09:00:00Z",
        "scanner_version": "0.2.0",
        "vcs_provider": "github",
        "run_type": "scan",
        "mode": "internal",
        "policy_mode": "cognitive_md",
        "policy_sha256": "a" * 64,
        "frameworks_active": ["ISO_27001_2022", "SOC_2", "GDPR", "DORA"],
        "privacy_policy": {
            "source_code_persisted": False,
            "llm_egress_target": "customer_mistral_eu",
            "min_contributors_k": 3,
            "min_large_prs_n": 3,
            "contributor_window_days": 180,
        },
        "lanes": {
            "safe_compliance": {
                "status": "COMPLETED",
                "files_triaged": 14,
                "files_evaluated_by_llm": 3,
                "llm_calls_made": 3,
                "finding_counts": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0},
                "findings": [
                    {
                        "finding_id": "b" * 64,
                        "control_id": "FS-LOG-01",
                        "signal_category": "LOG_RETENTION_REDUCED",
                        "severity": "HIGH",
                        "confidence": 0.92,
                        "module_path": "infra/terraform",
                        "file_path": "infra/terraform/cloudwatch.tf",
                        "line_number": 42,
                        "framework_clauses": ["ISO_27001_2022:A.8.15", "SOC_2:CC7.2"],
                        "deal_consequence_tag": "AUDIT_EXCEPTION_RISK",
                    }
                ],
            },
            "yours_ip_hygiene": {
                "status": "COMPLETED",
                "manifests_scanned": 1,
                "sbom_used": False,
                "finding_counts": {
                    "COPYLEFT_DENY": 1,
                    "COPYLEFT_WARN": 0,
                    "UNKNOWN_LICENSE": 0,
                    "SOURCE_MAP": 0,
                },
                "findings": [
                    {
                        "rule_id": "COPYLEFT_DENY",
                        "severity": "HIGH",
                        "manifest_path": "package-lock.json",
                        "package_name": "synthetic-pdf-kit",
                        "package_version": "2.4.1",
                        "spdx_id": "AGPL-3.0-only",
                        "deal_consequence_tag": "IP_CHAIN_OF_TITLE_CONTAMINATION",
                    }
                ],
            },
            "oversight": {
                "status": "COMPLETED",
                "window_days": 90,
                "repo_overview": {
                    "total_merged_prs_analyzed": 10,
                    "bots_and_excluded_prs_skipped": 1,
                    "critical_path_merged_prs": 5,
                    "critical_path_pr_share_pct": 50.0,
                },
                "critical_path_modules": [
                    {
                        "module_path": "src/billing",
                        "status": "REPORTED",
                        "basis": "COGNITIVE_MD",
                        "large_critical_path_pr_count": 4,
                        "folded_duplicate_pr_count": 0,
                        "zero_comment_approval_rate": 0.5,
                        "fast_uncommented_approval_rate": 0.25,
                        "median_last_push_to_approval_min": 10.0,
                        "post_first_review_commit_ratio": 0.25,
                        "risk_flag": "HIGH_REVIEW_COMPRESSION",
                        "drift_delta": {
                            "zero_comment_approval_rate_delta": 0.1,
                            "median_approval_min_delta": 2.0,
                            "direction": "DEGRADING",
                        },
                        "concentration_risk": "HEALTHY",
                    },
                    {
                        "module_path": "src/routes/{id}",
                        "status": "SUPPRESSED_K_ANONYMITY",
                        "basis": "COGNITIVE_MD",
                    },
                ],
                "diligence_continuity": None,
            },
        },
    }


def write_receipt(tmp_path: Path, payload: object, name: str = "firmsafe-summary.json") -> Path:
    target = tmp_path / name
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def test_v01_and_v02_load_and_normalize(tmp_path):
    older = write_receipt(tmp_path, v01_receipt(), "older.json")
    newer = write_receipt(tmp_path, v02_receipt(), "newer.json")
    bundle = load_bundle([newer, older], rendered_at_utc="2026-12-19T15:00:00Z")

    assert bundle["bundle_version"] == "0.2.0"
    assert bundle["rendered_at_utc"] == "2026-12-19T15:00:00Z"
    assert bundle["report_title"] == "FirmSafe Verification & Governance Report"
    assert bundle["is_demo"] is False
    assert bundle["demo_preset"] is None
    assert bundle["show_benchmark_overlay"] is True
    assert bundle["benchmark_reference"] == BENCHMARK_REFERENCE
    assert len(bundle["receipts"]) == 2

    # Chronological ordering, not input order.
    first, second = bundle["receipts"]
    assert first["source_filename"] == "older.json"
    assert second["source_filename"] == "newer.json"
    assert [item["receipt_index"] for item in bundle["receipts"]] == [0, 1]

    for receipt, path in ((first, older), (second, newer)):
        raw = path.read_bytes()
        assert receipt["sha256"] == hashlib.sha256(raw).hexdigest()
        assert receipt["verifier_version"] == ve.VERIFIER_VERSION
        assert receipt["canonical_json"] == raw.decode("utf-8")
        assert hashlib.sha256(receipt["canonical_json"].encode("utf-8")).hexdigest() == receipt["sha256"]
        assert receipt["is_demo"] is False
        assert receipt["demo_preset"] is None

    normalized_v1 = first["normalized"]
    assert normalized_v1["schema_version"] == "0.1.0"
    assert normalized_v1["lanes"]["safe_compliance"]["status"] == NOT_IN_SCHEMA_V01
    assert normalized_v1["lanes"]["yours_ip_hygiene"]["status"] == NOT_IN_SCHEMA_V01
    assert normalized_v1["lanes"]["safe_compliance"]["findings"] == []
    assert normalized_v1["lanes"]["yours_ip_hygiene"]["findings"] == []
    assert normalized_v1["lanes"]["oversight"]["window_days"] == 90
    assert normalized_v1["lanes"]["oversight"]["repo_overview"] == v01_receipt()["repo_overview"]
    assert normalized_v1["lanes"]["oversight"]["critical_path_modules"] == v01_receipt()["critical_path_modules"]
    assert normalized_v1["lanes"]["oversight"]["diligence_continuity"] is None
    assert normalized_v1["privacy_policy"]["source_code_persisted"] is False
    assert normalized_v1["privacy_policy"]["min_contributors_k"] == 3

    normalized_v2 = second["normalized"]
    assert normalized_v2 == v02_receipt()


def test_crosswalk_catalog_is_hydrated_from_rules(tmp_path):
    target = write_receipt(tmp_path, v02_receipt())
    bundle = load_bundle([target])
    catalog = bundle["crosswalk_catalog"]
    assert "FS-LOG-01" in catalog
    assert "FS-AI-01" in catalog
    entry = catalog["FS-LOG-01"]
    assert entry["lane"] == "safe"
    assert entry["title"]
    assert entry["auditor_context"]
    assert entry["frameworks"]["ISO_27001_2022"] == ["A.8.15"]
    assert entry["frameworks"]["SOC_2"] == ["CC7.2"]
    assert entry["frameworks"]["GDPR"] == ["Art. 5(2)"]


def test_directory_is_non_recursive_and_ignores_non_json(tmp_path):
    root = tmp_path / "receipts"
    root.mkdir()
    write_receipt(root, v01_receipt(), "one.json")
    write_receipt(root, v02_receipt(), "two.json")
    (root / "notes.txt").write_text("not a receipt", encoding="utf-8")
    nested = root / "nested"
    nested.mkdir()
    write_receipt(nested, v02_receipt(), "hidden.json")

    bundle = load_bundle(root)
    assert [item["source_filename"] for item in bundle["receipts"]] == ["one.json", "two.json"]


def test_single_path_and_directory_scan_are_equivalent(tmp_path):
    target = write_receipt(tmp_path, v02_receipt())
    assert len(load_bundle(target)["receipts"]) == 1
    assert len(load_bundle([tmp_path])["receipts"]) == 1


def test_missing_path_unreadable_invalid_json_and_empty_directory_are_config_errors(tmp_path):
    with pytest.raises(ViewerLoadError) as missing:
        load_bundle([tmp_path / "does-not-exist.json"])
    assert missing.value.exit_code == 3

    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ViewerLoadError) as empty_error:
        load_bundle([empty])
    assert "no .json" in str(empty_error.value)
    assert empty_error.value.exit_code == 3

    non_json = tmp_path / "only-text"
    non_json.mkdir()
    (non_json / "notes.txt").write_text("hello", encoding="utf-8")
    with pytest.raises(ViewerLoadError):
        load_bundle([non_json])

    broken = tmp_path / "broken.json"
    broken.write_text('{"schema_version": "0.2.0",', encoding="utf-8")
    with pytest.raises(ViewerLoadError) as invalid:
        load_bundle([broken])
    assert isinstance(invalid.value, ViewerVerificationError)
    assert isinstance(invalid.value, ve.VerificationFailure)
    assert invalid.value.rule == "RULE_JSON_PARSE"
    assert invalid.value.path == "$"
    assert str(invalid.value) == "rule=RULE_JSON_PARSE path=$"
    assert invalid.value.exit_code == 2
    assert ViewerLoadError.exit_code == 3

    unreadable = write_receipt(tmp_path, v02_receipt(), "unreadable.json")
    if os.geteuid() != 0:
        unreadable.chmod(0)
        try:
            with pytest.raises(ViewerLoadError) as denied:
                load_bundle([unreadable])
            assert denied.value.exit_code == 3
        finally:
            unreadable.chmod(0o600)


@pytest.mark.parametrize(
    "poison, secret, rule, path",
    [
        (
            lambda d: d["lanes"]["oversight"]["critical_path_modules"][0].__setitem__(
                "module_path", "src/leak@example.com"
            ),
            "leak@example.com",
            "RULE_FORBIDDEN_EMAIL",
            "$.lanes.oversight.critical_path_modules[0].module_path",
        ),
        (
            lambda d: d["lanes"]["safe_compliance"]["findings"][0].__setitem__(
                "signal_category", "LOG @operator"
            ),
            "@operator",
            "RULE_FORBIDDEN_HANDLE",
            "$.lanes.safe_compliance.findings[0].signal_category",
        ),
        (
            lambda d: d["lanes"]["safe_compliance"]["findings"][0].__setitem__("diff", "raw text"),
            "raw text",
            "RULE_FORBIDDEN_KEY",
            "$.lanes.safe_compliance.findings[0].<unknown_key>",
        ),
        (
            lambda d: d["lanes"]["safe_compliance"]["findings"][0].__setitem__("patch", "raw text"),
            "raw text",
            "RULE_FORBIDDEN_KEY",
            "$.lanes.safe_compliance.findings[0].<unknown_key>",
        ),
        (
            lambda d: d["lanes"]["oversight"]["critical_path_modules"][0].__setitem__(
                "large_critical_path_pr_count", 2
            ),
            "=2",
            "RULE_SCHEMA_VALUE",
            "$.lanes.oversight.critical_path_modules[0].large_critical_path_pr_count",
        ),
        (
            lambda d: d["lanes"]["oversight"]["critical_path_modules"][1].__setitem__(
                "zero_comment_approval_rate", 0.25
            ),
            "0.25",
            "RULE_SCHEMA_KEYS",
            "$.lanes.oversight.critical_path_modules[1].zero_comment_approval_rate",
        ),
    ],
)
def test_poisoned_receipts_are_refused_without_echoing_values(
    tmp_path, poison, secret, rule, path
):
    payload = v02_receipt()
    poison(payload)
    target = write_receipt(tmp_path, payload)
    with pytest.raises(ViewerVerificationError) as caught:
        load_bundle([target])
    message = str(caught.value)
    assert caught.value.rule == rule
    assert caught.value.path == path
    assert message == f"rule={rule} path={path}"
    assert secret not in message
    assert caught.value.exit_code == 2
    assert target.exists()


def test_poisoned_v01_receipt_is_refused_without_echoing_value(tmp_path):
    payload = v01_receipt()
    payload["critical_path_modules"][0]["module_path"] = "services/alice@example.com"
    target = write_receipt(tmp_path, payload)
    with pytest.raises(ViewerLoadError) as caught:
        load_bundle([target])
    assert "RULE_FORBIDDEN_EMAIL" in str(caught.value)
    assert "alice@example.com" not in str(caught.value)

def test_verification_failure_uses_exit_code_two_and_config_error_three():
    assert ViewerVerificationError.exit_code == 2
    assert ViewerLoadError.exit_code == 3
    failure = ve.VerificationFailure("RULE_JSON_PARSE", "$")
    error = ViewerVerificationError(failure)
    assert error.exit_code == 2
    assert ViewerLoadError("bad input").exit_code == 3


def test_receipt_file_over_size_limit_is_refused_before_parsing(tmp_path, monkeypatch):
    huge = tmp_path / "huge.json"
    secret = "SENSITIVE_RECEIPT_VALUE"
    huge.write_text('{"payload": "' + secret + '"}' + ("x" * 200), encoding="utf-8")
    monkeypatch.setattr(viewer_loader, "MAX_RECEIPT_BYTES", 64)
    with pytest.raises(ViewerLoadError) as caught:
        load_bundle([huge])
    message = str(caught.value)
    assert message == "receipt file exceeds the 64 byte size limit"
    assert secret not in message
    assert caught.value.exit_code == 3


def test_directory_scan_receipt_count_is_limited(tmp_path, monkeypatch):
    directory = tmp_path / "many"
    directory.mkdir()
    for index in range(3):
        write_receipt(directory, v02_receipt(), f"receipt-{index}.json")
    monkeypatch.setattr(viewer_loader, "MAX_RECEIPTS_PER_DIRECTORY", 2)
    with pytest.raises(ViewerLoadError) as caught:
        load_bundle([directory])
    message = str(caught.value)
    assert message == "directory contains more than 2 .json receipt files"
    assert "receipt-0" not in message


def test_directory_scan_skips_symbolic_links(tmp_path):
    directory = tmp_path / "receipts"
    directory.mkdir()
    write_receipt(directory, v01_receipt(), "real.json")
    outside = write_receipt(tmp_path, v02_receipt(), "outside.json")
    link = directory / "linked.json"
    os.symlink(outside, link)
    bundle = load_bundle([directory])
    assert [item["source_filename"] for item in bundle["receipts"]] == ["real.json"]


def test_normalize_receipt_refuses_incomplete_documents_with_load_error():
    for incomplete in (
        {},
        {"schema_version": "0.1.0"},
        {"schema_version": "0.2.0"},
        {"schema_version": "0.1.0", "generated_at_utc": "SENTINEL"},
    ):
        with pytest.raises(ViewerLoadError) as caught:
            normalize_receipt(incomplete)
        assert "SENTINEL" not in str(caught.value)
