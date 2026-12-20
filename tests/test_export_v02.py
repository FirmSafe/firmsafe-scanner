"""Schema 0.2.0 export, verifier, drift and diligence tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from firmsafe import cli, report, verify_export as ve
from firmsafe.metrics import compute_module_reports
from firmsafe.models import PolicyConfigError
from test_ingest_github import FakeGitHub, api_file, api_pr

REPO_ROOT = Path(__file__).resolve().parents[1]
V2_POLICY = REPO_ROOT / "tests" / "fixtures" / "cognitive_v2.md"


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def v2_export() -> dict:
    return {
        "schema_version": "0.2.0",
        "generated_at_utc": "2026-12-19T09:00:00Z",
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
                "files_triaged": 1,
                "files_evaluated_by_llm": 1,
                "llm_calls_made": 1,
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
                        "package_name": "@scope/example-lib",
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
                        "module_path": "src/@acme/billing",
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
                        "module_path": "src/payments/routes/{id}",
                        "status": "SUPPRESSED_K_ANONYMITY",
                        "basis": "COGNITIVE_MD",
                    },
                ],
                "diligence_continuity": None,
            },
        },
    }


def write(tmp_path: Path, payload: object, name: str = "summary.json") -> Path:
    target = tmp_path / name
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def test_v2_valid_export_passes_and_receipt_hashes_file_bytes(tmp_path, capsys):
    target = write(tmp_path, v2_export())
    raw = target.read_bytes()
    assert ve.verify_file(target) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == f"[FIRMSAFE-VERIFY-PASS] verifier=0.2.0 sha256={ve.hashlib.sha256(raw).hexdigest()}\n"
    assert target.exists()


@pytest.mark.parametrize(
    "poison, secret, rule",
    [
        (lambda d: d["lanes"]["oversight"]["critical_path_modules"][0].__setitem__("module_path", "src/alice@example.com"),
         "alice@example.com", "RULE_FORBIDDEN_EMAIL"),
        (lambda d: d["lanes"]["safe_compliance"].__setitem__("file_path", "x"), "x", "RULE_SCHEMA_KEYS"),
        (lambda d: d["lanes"]["safe_compliance"]["findings"][0].__setitem__("deal_consequence_tag", "import os"),
         "import os", "RULE_FORBIDDEN_DIFF_OR_CODE"),
        (lambda d: d["lanes"]["safe_compliance"]["findings"][0].__setitem__("deal_consequence_tag", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
         "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "RULE_FORBIDDEN_SECRET"),
        (lambda d: d["lanes"]["safe_compliance"]["findings"][0].__setitem__("deal_consequence_tag", "line\nbreak"),
         "line", "RULE_CONTROL_CHAR"),
        (lambda d: d["lanes"]["yours_ip_hygiene"]["findings"][0].__setitem__("deal_consequence_tag", "b" * 40),
         "b" * 40, "RULE_FORBIDDEN_HEX_DIGEST"),
    ],
)
def test_v2_poisoned_exports_fail_without_echoing_and_are_deleted(tmp_path, capsys, poison, secret, rule):
    payload = v2_export()
    poison(payload)
    target = write(tmp_path, payload)
    assert ve.verify_file(target) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"rule={rule}" in captured.err
    assert secret not in captured.out + captured.err
    assert not target.exists()


def test_v2_forbidden_keys_are_refused_without_echoing_key(tmp_path, capsys):
    payload = v2_export()
    payload["lanes"]["safe_compliance"]["findings"][0]["body"] = "text"
    target = write(tmp_path, payload)
    assert ve.verify_file(target) == 2
    captured = capsys.readouterr()
    assert "RULE_FORBIDDEN_KEY" in captured.err
    assert "body" not in captured.err and "text" not in captured.err
    assert not target.exists()


def test_v2_diligence_data_is_refused_in_internal_mode(tmp_path, capsys):
    payload = v2_export()
    payload["lanes"]["oversight"]["diligence_continuity"] = {
        "single_maintainer_module_count": 1,
        "unowned_critical_path_module_count": 1,
        "modules_by_concentration_bucket": {
            "under_50_pct": 0,
            "50_to_79_pct": 0,
            "80_pct_or_more": 1,
        },
    }
    target = write(tmp_path, payload)
    assert ve.verify_file(target) == 2
    captured = capsys.readouterr()
    assert "path=$.lanes.oversight.diligence_continuity" in captured.err
    assert not target.exists()


def test_v2_valid_diligence_export_passes(tmp_path):
    payload = v2_export()
    payload["mode"] = "diligence"
    payload["lanes"]["oversight"]["diligence_continuity"] = {
        "single_maintainer_module_count": 1,
        "unowned_critical_path_module_count": 0,
        "modules_by_concentration_bucket": {
            "under_50_pct": 1,
            "50_to_79_pct": 0,
            "80_pct_or_more": 0,
        },
    }
    target = write(tmp_path, payload)
    assert ve.verify_file(target) == 0


def make_fake_scan(monkeypatch, *, previous: bool = False, old_prs: int = 0):
    fake = FakeGitHub([])
    fake.install(monkeypatch)
    now = datetime.now(timezone.utc)
    counter = 10

    def add_pr(index: int, author: str, path: str, days_ago: int, reviewer: str):
        nonlocal counter
        merged = now - timedelta(days=days_ago)
        counter += 1
        fake.prs[counter] = api_pr(
            counter,
            author=author,
            merged=merged,
            files=[api_file(path, 150, 150)],
            reviews=[
                {
                    "user": {"login": reviewer, "type": "User"},
                    "state": "APPROVED",
                    "submitted_at": iso(merged - timedelta(minutes=30)),
                    "body": "",
                }
            ],
            comments=[
                {
                    "user": {"login": reviewer, "type": "User"},
                    "created_at": iso(merged - timedelta(minutes=60)),
                    "body": "Please check the retry path and add a test for it.",
                }
            ],
            commits=[
                {
                    "sha": "f" * 40,
                    "parents": [{}],
                    "commit": {
                        "message": "Update",
                        "author": {"date": iso(merged - timedelta(hours=2))},
                        "committer": {"date": iso(merged - timedelta(hours=2))},
                    },
                }
            ],
        )

    for i in range(3):
        add_pr(i, f"author{i}", f"src/billing/current{i}.py", days_ago=2 + i, reviewer=f"rev{i}")
    if old_prs:
        for i in range(old_prs):
            add_pr(i, f"old{i}", f"src/billing/old{i}.py", days_ago=120 + i, reviewer=f"oldrev{i}")
    return fake, now


def test_cli_v2_scan_writes_verified_export_report_and_numbers(tmp_path, monkeypatch, capsys):
    fake, _now = make_fake_scan(monkeypatch)
    monkeypatch.chdir(tmp_path)
    for name in ("GITHUB_TOKEN", "GITHUB_API_URL", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(name, raising=False)
    code = cli.main(
        [
            "scan",
            "--repo",
            "acme/shop",
            "--policy",
            str(V2_POLICY),
            "--out-json",
            "summary.json",
            "--out-md",
            "report.md",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert "verifier=0.2.0 sha256=" in captured.out
    payload = json.loads((tmp_path / "summary.json").read_text())
    assert payload["schema_version"] == "0.2.0"
    assert payload["mode"] == "internal"
    assert payload["lanes"]["oversight"]["diligence_continuity"] is None
    module = payload["lanes"]["oversight"]["critical_path_modules"][0]
    assert module["module_path"] == "src/billing"
    assert module["large_critical_path_pr_count"] == 3
    assert "drift_delta" in module and "concentration_risk" in module
    text = (tmp_path / "report.md").read_text()
    assert "src/billing" in text and "SOC 2 governance crosswalk" in text
    assert ve.verify_file(tmp_path / "summary.json") == 0


def test_cli_default_internal_mode_matches_old_oversight_numbers(tmp_path, monkeypatch, capsys):
    fake, _now = make_fake_scan(monkeypatch)
    monkeypatch.chdir(tmp_path)
    for name in ("GITHUB_TOKEN", "GITHUB_API_URL", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(name, raising=False)
    code = cli.main(["scan", "--repo", "acme/shop", "--policy", str(V2_POLICY), "--days", "90"])
    assert code == 0
    payload = json.loads((tmp_path / "firmsafe-summary.json").read_text())
    v2_module = payload["lanes"]["oversight"]["critical_path_modules"][0]
    assert v2_module["zero_comment_approval_rate"] == 0.0
    assert v2_module["fast_uncommented_approval_rate"] == 0.0
    assert v2_module["large_critical_path_pr_count"] == 3


def test_diligence_requires_both_flags(tmp_path, monkeypatch, capsys):
    make_fake_scan(monkeypatch)
    monkeypatch.chdir(tmp_path)
    for argv in (
        ["scan", "--repo", "acme/shop", "--policy", str(V2_POLICY), "--mode", "diligence"],
        ["scan", "--repo", "acme/shop", "--policy", str(V2_POLICY), "--authorize-diligence-export"],
    ):
        code = cli.main(argv)
        assert code == 3
        assert "[FIRMSAFE-CONFIG]" in capsys.readouterr().err


def test_diligence_export_has_only_aggregate_counts(tmp_path, monkeypatch, capsys):
    make_fake_scan(monkeypatch)
    monkeypatch.chdir(tmp_path)
    code = cli.main(
        [
            "scan",
            "--repo",
            "acme/shop",
            "--policy",
            str(V2_POLICY),
            "--mode",
            "diligence",
            "--authorize-diligence-export",
            "--out-json",
            "d.summary.json",
            "--out-md",
            "d.report.md",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0, captured.err
    payload = json.loads((tmp_path / "d.summary.json").read_text())
    assert payload["mode"] == "diligence"
    continuity = payload["lanes"]["oversight"]["diligence_continuity"]
    assert set(continuity) == {
        "single_maintainer_module_count",
        "unowned_critical_path_module_count",
        "modules_by_concentration_bucket",
    }
    assert "author0" not in json.dumps(payload)
    assert ve.verify_file(tmp_path / "d.summary.json") == 0


def test_compare_previous_window_reads_previous_pull_requests_and_counts_requests(tmp_path, monkeypatch, capsys):
    fake, _now = make_fake_scan(monkeypatch, old_prs=3)
    monkeypatch.chdir(tmp_path)
    code = cli.main(["scan", "--repo", "acme/shop", "--policy", str(V2_POLICY)])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    # Previous-window pull requests are listed and their commits fetched too.
    assert any("/files" in p for p in fake.paths())
    paths = fake.paths()
    file_calls = [p for p in paths if p.endswith("/files")]
    assert len(file_calls) >= 6


def test_failed_verification_never_deletes_a_symbolic_link(tmp_path, capsys):
    payload = v2_export()
    payload["lanes"]["oversight"]["critical_path_modules"][0]["module_path"] = "src/alice@example.com"
    target = write(tmp_path, payload, "real.json")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert ve.verify_file(link) == 2
    assert link.is_symlink() and link.exists()
    assert target.exists()
    assert "alice@example.com" not in capsys.readouterr().err


def test_old_summary_comment_escapes_module_path_and_risk_flag():
    summary = {
        "schema_version": "0.1.0",
        "repo_overview": {"total_merged_prs_analyzed": 3, "critical_path_merged_prs": 1},
        "critical_path_modules": [
            {
                "module_path": "services/a|b<script>",
                "status": "REPORTED",
                "risk_flag": "HIGH|<script>",
                "large_critical_path_pr_count": 3,
            }
        ],
    }
    comment = report.render_summary_comment(summary)
    assert "services/a\\|b&lt;script&gt;" in comment
    assert "HIGH\\|&lt;script&gt;" in comment
    assert "<script>" not in comment


def test_summary_comment_and_sarif_hold_no_diff_or_personal_data():
    payload = v2_export()
    comment = report.render_summary_comment(payload)
    assert "FS-LOG-01" in comment and "COPYLEFT_DENY" in comment
    assert "src/@acme/billing" not in comment  # module paths stay in the report, not the comment
    sarif = report.build_sarif(payload)
    assert sarif["version"] == "2.1.0"
    dumped = json.dumps(sarif)
    assert "FS-LOG-01" in dumped and "COPYLEFT_DENY" in dumped
    assert "rationale" not in dumped and "diff --git" not in dumped
