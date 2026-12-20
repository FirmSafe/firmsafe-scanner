"""Offline tests for checkpoint/resume after exit code 4."""

from __future__ import annotations

import copy
import json
import os
from datetime import timedelta
from pathlib import Path

import pytest

from firmsafe import cli
from firmsafe.ingest_github import GitHubClient
from firmsafe.metrics import compute_module_reports
from firmsafe.models import ApiBudgetError, PolicyConfigError
from firmsafe.policy import MAX_POLICY_BYTES, heuristic_policy, policy_from_mapping
from firmsafe.vcs.checkpoint import (
    CHECKPOINT_KEYS,
    load_checkpoint,
    policy_fingerprint,
    save_checkpoint,
)
from test_ingest_github import NOW, FakeGitHub, api_file, api_pr

POLICY_TEXT = """---
spec_version: "0.1"
policy_owner: "team"
window_days: 90
critical_paths:
  - "services/billing/**"
---
# policy
"""

POLICY = policy_from_mapping(
    {
        "spec_version": "0.1",
        "policy_owner": "team",
        "window_days": 90,
        "critical_paths": ["services/billing/**"],
    }
)

def v2_mapping() -> dict:
    return {
        "schema_version": "0.2.0",
        "mode": "internal",
        "policy_owner": "team",
        "org_profile": {
            "region": "EU",
            "sector": "fintech",
            "data_classes": ["pii"],
            "frameworks": ["ISO_27001_2022", "SOC_2", "GDPR"],
        },
        "critical_paths": ["services/billing/**"],
        "oversight": {
            "enabled": True,
            "window_days": 90,
            "compare_previous_window": True,
            "large_pr_min_net_loc": 150,
            "fast_approval_max_min": 2.5,
            "min_contributors_k": 4,
            "min_large_prs_n": 5,
            "contributor_window_days": 270,
        },
        "yours_ip_hygiene": {
            "enabled": True,
            "copyleft_deny": ["GPL-3.0-only"],
            "copyleft_warn": ["MPL-2.0"],
            "check_source_maps": False,
        },
        "safe_compliance": {
            "enabled": True,
            "trigger_scope": "all_code",
            "max_llm_files_per_pr": 3,
            "max_diff_chars_per_file": 1000,
            "post_inline_comments": True,
            "block_on_severity": "high",
            "comment_language": "de",
        },
        "lanes": ["oversight", "yours", "safe"],
    }


V2_POLICY = policy_from_mapping(v2_mapping(), notes="Policy context notes for the resumed scan.")

DIFF_SECRET = "SECRET_DIFF_CONTENT_MUST_NOT_APPEAR"
REVIEW_SECRET = "SECRET_REVIEW_BODY_MUST_NOT_APPEAR"
COMMIT_SECRET = "SECRET_COMMIT_MESSAGE_MUST_NOT_APPEAR"
SHA_SECRET = "f" * 40


def iso(value) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_prs(fake: FakeGitHub) -> None:
    for index, author in enumerate(("alice-secret", "carol-secret", "dave-secret")):
        merged = NOW - timedelta(days=index + 1)
        fake.prs[index + 1] = api_pr(
            index + 1,
            author=author,
            merged=merged,
            files=[api_file(f"services/billing/{index}.py", 150, 150)],
            reviews=[
                {
                    "user": {"login": f"reviewer-{index}", "type": "User"},
                    "state": "APPROVED",
                    "submitted_at": iso(merged - timedelta(minutes=30)),
                    "body": REVIEW_SECRET,
                }
            ],
            comments=[
                {
                    "user": {"login": f"commenter-{index}", "type": "User"},
                    "created_at": iso(merged - timedelta(minutes=60)),
                    "body": REVIEW_SECRET,
                }
            ],
            issue_comments=[
                {
                    "user": {"login": f"talker-{index}", "type": "User"},
                    "created_at": iso(merged - timedelta(minutes=50)),
                    "body": REVIEW_SECRET,
                }
            ],
            commits=[
                {
                    "sha": SHA_SECRET,
                    "parents": [{"sha": "0" * 40}],
                    "commit": {
                        "message": COMMIT_SECRET,
                        "author": {"date": iso(merged - timedelta(hours=1))},
                        "committer": {"date": iso(merged - timedelta(hours=1))},
                    },
                }
            ],
        )
        fake.prs[index + 1]["files"][0]["patch"] = f"@@ -1,2 +1,2 @@\n+{DIFF_SECRET}\n"


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    fake = FakeGitHub([])
    fake.install(monkeypatch)
    return fake


def client(**kwargs) -> GitHubClient:
    settings = {"base_url": "https://api.example.test", "token": "tok-secret"} | kwargs
    return GitHubClient(**settings)


def checkpoint_payload(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_checkpoint_resume_after_budget_exit_matches_an_uninterrupted_scan(tmp_path, fake):
    make_prs(fake)
    checkpoint = tmp_path / ".firmsafe-checkpoint.json"

    # 1 listing + 5 requests for the first PR touching critical code paths; the next PR stops at the budget.
    with pytest.raises(ApiBudgetError, match="budget of 6 requests is exhausted"):
        client(max_api_requests=6).scan(
            "acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint
        )
    assert checkpoint.exists()
    saved = checkpoint_payload(checkpoint)
    assert set(saved) <= CHECKPOINT_KEYS
    assert saved["phase"] == "fetching"
    assert saved["listing_page"] == 1
    assert len(saved["records"]) == 1
    assert [item["number"] for item in saved["pending"]] == [2, 3]
    assert (os.stat(checkpoint).st_mode & 0o777) == 0o600

    raw = checkpoint.read_text(encoding="utf-8")
    for leaked in (
        "alice-secret",
        "carol-secret",
        "dave-secret",
        "reviewer-0",
        "commenter-0",
        "talker-0",
        REVIEW_SECRET,
        COMMIT_SECRET,
        DIFF_SECRET,
        SHA_SECRET,
        "raw_url",
    ):
        assert leaked not in raw, leaked

    calls_before_resume = len(fake.calls)
    resumed = client(max_api_requests=100).scan(
        "acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint
    )
    assert not checkpoint.exists()
    resume_paths = fake.paths()[calls_before_resume:]
    # The resumed run does not list the window again or fetch the finished PR again.
    assert "/repos/acme/shop/pulls" not in resume_paths
    assert not any("/pulls/1/" in path for path in resume_paths)
    assert any("/pulls/2/files" in path for path in resume_paths)
    assert any("/pulls/3/files" in path for path in resume_paths)
    assert len(resumed.records) == 3

    # Compare the resulting aggregate metrics with a fresh uninterrupted scan.
    fresh = client(max_api_requests=100).scan("acme/shop", POLICY, now=NOW)
    assert resumed.repo_overview == fresh.repo_overview
    assert resumed.total_merged_prs_analyzed == fresh.total_merged_prs_analyzed == 3
    assert resumed.critical_path_merged_prs == fresh.critical_path_merged_prs == 3
    assert resumed.scanned_at == fresh.scanned_at == NOW
    assert resumed.metrics_cutoff == fresh.metrics_cutoff
    assert resumed.privacy_cutoff == fresh.privacy_cutoff
    resumed_reports = compute_module_reports(
        resumed.records, resumed.policy, resumed.metrics_cutoff, resumed.privacy_cutoff
    )
    fresh_reports = compute_module_reports(
        fresh.records, fresh.policy, fresh.metrics_cutoff, fresh.privacy_cutoff
    )
    assert resumed_reports == fresh_reports
    # The token sets agree in cardinality even though each fresh run has its own key.
    def tokens(records):
        return {
            token
            for record in records
            for token in (
                [record.author_token]
                + [review.reviewer_token for review in record.reviews]
                + [comment.author_token for comment in record.inline_comments]
                + [comment.author_token for comment in record.conversation_comments]
            )
        }

    assert len(tokens(resumed.records)) == len(tokens(fresh.records)) == 12


def test_checkpoint_resumes_mid_listing_without_refetching_the_first_page(tmp_path, fake):
    make_prs(fake)
    fake.page_size = 2
    checkpoint = tmp_path / "state.json"

    with pytest.raises(ApiBudgetError, match="budget of 1 requests is exhausted"):
        client(max_api_requests=1).scan("acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint)
    saved = checkpoint_payload(checkpoint)
    assert saved["phase"] == "listing"
    assert saved["listing_page"] == 2
    assert len(saved["pending"]) == 2

    calls_before = len(fake.calls)
    result = client(max_api_requests=100).scan(
        "acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint
    )
    assert not checkpoint.exists()
    paths = fake.paths()[calls_before:]
    listing = [path for path in paths if path == "/repos/acme/shop/pulls"]
    assert len(listing) == 1  # only page 2 is fetched again
    assert len(result.records) == 3


def test_checkpoint_file_is_only_written_on_exit_4_and_deleted_on_success(tmp_path, fake):
    make_prs(fake)
    checkpoint = tmp_path / "cp.json"
    result = client().scan("acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint)
    assert len(result.records) == 3
    assert not checkpoint.exists()


def test_a_checkpoint_keeps_the_same_result_after_a_retry_with_a_new_process(tmp_path, fake, monkeypatch):
    # Simulates two CLI processes: the first exits 4, the second finishes.
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_API_URL", raising=False)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    make_prs(fake)
    checkpoint = tmp_path / ".firmsafe-checkpoint.json"
    policy_file = tmp_path / "COGNITIVE.md"
    policy_file.write_text(POLICY_TEXT, encoding="utf-8")
    assert (
        cli.main(
            [
                "scan",
                "--repo",
                "acme/shop",
                "--policy",
                str(policy_file),
                "--max-api-requests",
                "6",
                "--out-json",
                str(tmp_path / "summary.json"),
                "--out-md",
                str(tmp_path / "report.md"),
                "--checkpoint-file",
                str(checkpoint),
            ]
        )
        == 4
    )
    assert checkpoint.exists()
    assert not (tmp_path / "summary.json").exists()
    assert not (tmp_path / "report.md").exists()
    assert (
        cli.main(
            [
                "scan",
                "--repo",
                "acme/shop",
                "--policy",
                str(policy_file),
                "--max-api-requests",
                "100",
                "--out-json",
                str(tmp_path / "summary.json"),
                "--out-md",
                str(tmp_path / "report.md"),
                "--checkpoint-file",
                str(checkpoint),
            ]
        )
        == 0
    )
    assert not checkpoint.exists()
    summary = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert summary["repo_overview"]["total_merged_prs_analyzed"] == 3
    assert summary["critical_path_modules"][0]["status"] == "REPORTED"
    # The checkpoint is never an export or a report.
    assert str(checkpoint) not in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_checkpoint_validation_rejects_wrong_repo_policy_and_bad_files(tmp_path, fake):
    make_prs(fake)
    checkpoint = tmp_path / "cp.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=6).scan("acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint)
    assert checkpoint.exists()
    with pytest.raises(PolicyConfigError, match="does not match this repository"):
        client().scan("other/shop", POLICY, now=NOW, checkpoint_file=checkpoint)
    other_policy = policy_from_mapping(
        {
            "spec_version": "0.1",
            "policy_owner": "team",
            "window_days": 90,
            "critical_paths": ["services/billing/**", "services/auth/**"],
        }
    )
    with pytest.raises(PolicyConfigError, match="does not match this scan policy"):
        client().scan("acme/shop", other_policy, now=NOW, checkpoint_file=checkpoint)
    assert load_checkpoint(checkpoint) is not None

    checkpoint.write_text('{"schema_version": "bad", "leak": "secret"}', encoding="utf-8")
    with pytest.raises(PolicyConfigError, match="checkpoint file is invalid") as caught:
        client().scan("acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint)
    assert "secret" not in str(caught.value) and "leak" not in str(caught.value)


def test_checkpoint_written_during_discovery_resumes_cleanly(tmp_path, fake):
    make_prs(fake)
    fake.repository = {"default_branch": "main"}
    fake.tree = {"truncated": False, "tree": [{"path": "services/billing/0.py", "type": "blob"}]}
    checkpoint = tmp_path / "discover-state.json"
    with pytest.raises(ApiBudgetError, match="budget of 1 requests is exhausted"):
        client(max_api_requests=1).scan(
            "acme/shop", heuristic_policy(), now=NOW, checkpoint_file=checkpoint
        )
    saved = checkpoint_payload(checkpoint)
    assert saved["phase"] == "discover"
    result = client(max_api_requests=100).scan(
        "acme/shop", heuristic_policy(), now=NOW, checkpoint_file=checkpoint
    )
    assert not checkpoint.exists()
    assert len(result.records) == 3


def test_unterminated_checkpoint_from_a_safe_lane_off_scan_holds_no_patch(tmp_path, fake):
    make_prs(fake)
    checkpoint = tmp_path / "cp.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=6).scan("acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint)
    saved = checkpoint_payload(checkpoint)
    for record in saved["records"]:
        for file_entry in record["files"]:
            assert set(file_entry) == {"filename", "additions", "deletions", "status"}
    assert DIFF_SECRET not in checkpoint.read_text(encoding="utf-8")


def test_policy_fingerprint_changes_when_previously_dropped_parts_differ():
    base = policy_fingerprint(V2_POLICY)
    mutations = [
        lambda data: data["org_profile"].__setitem__("frameworks", ["DORA"]),
        lambda data: data["org_profile"].__setitem__("data_classes", []),
        lambda data: data["org_profile"].__setitem__("region", "US"),
        lambda data: data["oversight"].__setitem__("compare_previous_window", False),
        lambda data: data["oversight"].__setitem__("enabled", False),
        lambda data: data["yours_ip_hygiene"].__setitem__("copyleft_warn", ["BUSL-1.1"]),
        lambda data: data["yours_ip_hygiene"].__setitem__("check_source_maps", True),
        lambda data: data["safe_compliance"].__setitem__("block_on_severity", "none"),
        lambda data: data["safe_compliance"].__setitem__("enabled", False),
        lambda data: data.__setitem__("lanes", ["oversight"]),
        lambda data: data.__setitem__("mode", "diligence"),
    ]
    for mutate in mutations:
        changed = copy.deepcopy(v2_mapping())
        mutate(changed)
        assert policy_fingerprint(policy_from_mapping(changed)) != base
    assert policy_fingerprint(policy_from_mapping(v2_mapping(), notes="other notes")) != base


def test_resumed_scan_restores_the_complete_policy(tmp_path, fake):
    make_prs(fake)
    checkpoint = tmp_path / "v2-policy.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=6).scan(
            "acme/shop", V2_POLICY, now=NOW, checkpoint_file=checkpoint
        )
    saved = load_checkpoint(checkpoint, V2_POLICY)
    assert saved is not None
    assert saved.effective_policy.org_profile.frameworks == (
        "ISO_27001_2022",
        "SOC_2",
        "GDPR",
    )
    assert saved.effective_policy.oversight is not None
    assert saved.effective_policy.oversight.compare_previous_window is True

    resumed = client(max_api_requests=100).scan(
        "acme/shop", V2_POLICY, now=NOW, checkpoint_file=checkpoint
    )
    assert not checkpoint.exists()
    assert resumed.policy.schema_version == V2_POLICY.schema_version
    assert resumed.policy.mode == V2_POLICY.mode
    assert resumed.policy.org_profile == V2_POLICY.org_profile
    assert resumed.policy.oversight == V2_POLICY.oversight
    assert resumed.policy.yours_ip_hygiene == V2_POLICY.yours_ip_hygiene
    assert resumed.policy.safe_compliance == V2_POLICY.safe_compliance
    assert resumed.policy.lanes == V2_POLICY.lanes
    assert resumed.policy.context_notes == V2_POLICY.context_notes
    assert policy_fingerprint(resumed.policy) == policy_fingerprint(V2_POLICY)


def test_github_resume_refuses_a_tampered_effective_policy(tmp_path, fake):
    make_prs(fake)
    checkpoint = tmp_path / "tampered.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=6).scan(
            "acme/shop", V2_POLICY, now=NOW, checkpoint_file=checkpoint
        )
    base = checkpoint_payload(checkpoint)
    mutations = [
        lambda policy: policy["privacy"].__setitem__("min_distinct_contributors_k", 3),
        lambda policy: policy["oversight"].__setitem__("compare_previous_window", False),
        lambda policy: policy["org_profile"].__setitem__("frameworks", ["DORA"]),
        lambda policy: policy["critical_path_rules"][0].__setitem__(
            "raw_pattern", "services/other/**"
        ),
    ]
    for mutate in mutations:
        payload = copy.deepcopy(base)
        mutate(payload["effective_policy"])
        checkpoint.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(PolicyConfigError, match="does not match this scan policy"):
            client(max_api_requests=100).scan(
                "acme/shop", V2_POLICY, now=NOW, checkpoint_file=checkpoint
            )


def test_checkpoint_keeps_free_form_policy_fields_out(tmp_path, fake):
    mapping = v2_mapping()
    mapping["org_profile"]["data_classes"] = ["SENSITIVE-DATA-CLASS-MARKER"]
    notes = "SENSITIVE-NOTES-MARKER operator notes"
    policy = policy_from_mapping(mapping, notes=notes)
    make_prs(fake)
    checkpoint = tmp_path / "free-text.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=6).scan(
            "acme/shop", policy, now=NOW, checkpoint_file=checkpoint
        )
    raw = checkpoint.read_text(encoding="utf-8")
    payload = checkpoint_payload(checkpoint)
    assert "SENSITIVE-NOTES-MARKER" not in raw
    assert "SENSITIVE-DATA-CLASS-MARKER" not in raw
    assert "context_notes" not in payload["effective_policy"]
    assert "data_classes" not in payload["effective_policy"]["org_profile"]
    assert len(payload["effective_policy"]["context_notes_sha256"]) == 64

    other_notes = policy_from_mapping(mapping, notes="different operator notes")
    with pytest.raises(PolicyConfigError, match="does not match this scan policy"):
        client(max_api_requests=100).scan(
            "acme/shop", other_notes, now=NOW, checkpoint_file=checkpoint
        )

    other_mapping = copy.deepcopy(mapping)
    other_mapping["org_profile"]["data_classes"] = ["another-data-class"]
    other_classes = policy_from_mapping(other_mapping, notes=notes)
    with pytest.raises(PolicyConfigError, match="does not match this scan policy"):
        client(max_api_requests=100).scan(
            "acme/shop", other_classes, now=NOW, checkpoint_file=checkpoint
        )

    resumed = client(max_api_requests=100).scan(
        "acme/shop", policy, now=NOW, checkpoint_file=checkpoint
    )
    assert not checkpoint.exists()
    assert resumed.policy.org_profile == policy.org_profile
    assert resumed.policy.context_notes == policy.context_notes
    assert policy_fingerprint(resumed.policy) == policy_fingerprint(policy)


def test_checkpoint_refuses_oversized_policy_fields(tmp_path, fake):
    make_prs(fake)
    checkpoint = tmp_path / "oversized-policy.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=6).scan(
            "acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint
        )
    base = checkpoint_payload(checkpoint)
    huge_string = copy.deepcopy(base)
    huge_string["effective_policy"]["policy_owner"] = "x" * (MAX_POLICY_BYTES + 1)
    huge_list = copy.deepcopy(base)
    huge_list["effective_policy"]["exclusions"]["bot_authors"] = [
        "bot-account"
    ] * (MAX_POLICY_BYTES // 10)
    for payload in (huge_string, huge_list):
        checkpoint.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(PolicyConfigError, match="checkpoint file is invalid"):
            client(max_api_requests=100).scan(
                "acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint
            )


def test_v020_checkpoint_without_the_complete_policy_exits_3(
    tmp_path, fake, monkeypatch, capsys
):
    make_prs(fake)
    checkpoint = tmp_path / "old-checkpoint.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=6).scan(
            "acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint
        )
    payload = checkpoint_payload(checkpoint)
    old_keys = (
        "spec_version",
        "policy_owner",
        "window_days",
        "policy_mode",
        "privacy",
        "thresholds",
        "critical_path_rules",
        "exclusions",
    )
    payload["effective_policy"] = {
        key: payload["effective_policy"][key] for key in old_keys
    }
    checkpoint.write_text(json.dumps(payload), encoding="utf-8")
    policy_file = tmp_path / "COGNITIVE.md"
    policy_file.write_text(POLICY_TEXT, encoding="utf-8")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_API_URL", raising=False)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    code = cli.main(
        [
            "scan",
            "--repo",
            "acme/shop",
            "--policy",
            str(policy_file),
            "--out-json",
            str(tmp_path / "summary.json"),
            "--out-md",
            str(tmp_path / "report.md"),
            "--checkpoint-file",
            str(checkpoint),
        ]
    )
    assert code == 3
    assert checkpoint.exists()
    assert not (tmp_path / "summary.json").exists()
    assert not (tmp_path / "report.md").exists()


def test_save_checkpoint_refuses_a_symlink_target(tmp_path, fake):
    make_prs(fake)
    checkpoint = tmp_path / "source.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=6).scan("acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint)
    state = load_checkpoint(checkpoint)
    assert state is not None
    victim = tmp_path / "victim.txt"
    victim.write_text("must stay untouched", encoding="utf-8")
    link = tmp_path / "checkpoint-link.json"
    link.symlink_to(victim)
    with pytest.raises(OSError):
        save_checkpoint(link, state)
    assert link.is_symlink()
    assert victim.read_text(encoding="utf-8") == "must stay untouched"


def test_load_checkpoint_refuses_symlinks_and_checks_size_before_reading(tmp_path, fake, monkeypatch):
    from firmsafe.vcs import checkpoint as checkpoint_module

    make_prs(fake)
    checkpoint = tmp_path / "source.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=6).scan("acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint)
    link = tmp_path / "link.json"
    link.symlink_to(checkpoint)
    with pytest.raises(PolicyConfigError, match="checkpoint file could not be read"):
        load_checkpoint(link)

    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b"{" + b" " * 200)
    monkeypatch.setattr(checkpoint_module, "MAX_CHECKPOINT_BYTES", 64)
    with pytest.raises(PolicyConfigError, match="checkpoint file is too large"):
        load_checkpoint(oversized)


def test_load_checkpoint_validates_record_fields(tmp_path, fake):
    make_prs(fake)
    checkpoint = tmp_path / "cp.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=6).scan("acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint)
    base = checkpoint_payload(checkpoint)
    assert base["records"][0]["files"][0]["additions"] == 150

    for mutate in (
        lambda record: record["files"][0].__setitem__("additions", -1),
        lambda record: record["files"][0].__setitem__("additions", "150"),
        lambda record: record["files"][0].__setitem__("deletions", True),
        lambda record: record["files"][0].__setitem__("status", ""),
        lambda record: record.__setitem__("is_bot_author", "false"),
        lambda record: record["reviews"][0].__setitem__("is_bot", 1),
        lambda record: record["inline_comments"][0].__setitem__("author_token", ""),
        lambda record: record["commits"][0].__setitem__("is_merge_commit", "no"),
    ):
        payload = copy.deepcopy(base)
        mutate(payload["records"][0])
        checkpoint.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(PolicyConfigError, match="checkpoint file is invalid"):
            load_checkpoint(checkpoint)


def test_resumed_scan_rejects_corrupted_counts_and_listing_page(tmp_path, fake):
    make_prs(fake)
    checkpoint = tmp_path / "cp.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=6).scan("acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint)
    base = checkpoint_payload(checkpoint)
    assert base["critical_path_prs"] == 1 and base["analyzed"] == 1

    # A forged critical code path count does not match the stored record.
    mutations = [
        {"critical_path_prs": 0},
        {"critical_path_prs": 2},
        {"analyzed": 0},
        {"analyzed": 200_000_000},
        {"listing_page": 2},
        {"listing_page": 200_000},
    ]
    for mutation in mutations:
        payload = copy.deepcopy(base)
        payload.update(mutation)
        checkpoint.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(PolicyConfigError, match="checkpoint file is invalid"):
            client(max_api_requests=100).scan(
                "acme/shop", POLICY, now=NOW, checkpoint_file=checkpoint
            )


def test_heuristic_scan_resumes_after_discovery_widened_the_rules(tmp_path, fake):
    make_prs(fake)
    fake.repository = {"default_branch": "main"}
    fake.tree = {
        "truncated": False,
        "tree": [
            {"path": ".github/workflows/release.yml", "type": "blob"},
            {"path": "services/billing/0.py", "type": "blob"},
        ],
    }
    checkpoint = tmp_path / "heuristic-state.json"
    # 3 discovery requests, 1 listing page and 5 requests for the first critical code path
    # PR; the next request is over the budget, so the scan stops after discovery.
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=10).scan(
            "acme/shop", heuristic_policy(), now=NOW, checkpoint_file=checkpoint
        )
    saved = checkpoint_payload(checkpoint)
    assert saved["phase"] == "fetching"
    widened = saved["effective_policy"]["critical_path_rules"]
    assert [rule["raw_pattern"] for rule in widened] != [
        rule.raw_pattern for rule in heuristic_policy().critical_path_rules
    ]
    result = client(max_api_requests=100).scan(
        "acme/shop", heuristic_policy(), now=NOW, checkpoint_file=checkpoint
    )
    assert not checkpoint.exists()
    assert len(result.records) == 3


def test_github_resume_refuses_a_tampered_heuristic_policy(tmp_path, fake):
    make_prs(fake)
    fake.repository = {"default_branch": "main"}
    fake.tree = {
        "truncated": False,
        "tree": [
            {"path": ".github/workflows/release.yml", "type": "blob"},
            {"path": "services/billing/0.py", "type": "blob"},
        ],
    }
    checkpoint = tmp_path / "tampered-heuristic.json"
    with pytest.raises(ApiBudgetError):
        client(max_api_requests=10).scan(
            "acme/shop", heuristic_policy(), now=NOW, checkpoint_file=checkpoint
        )
    base = checkpoint_payload(checkpoint)
    keyword_rules = [rule.raw_pattern for rule in heuristic_policy().critical_path_rules]
    found = [rule for rule in base["effective_policy"]["critical_path_rules"] if rule["basis"] == "FILE_TREE"]
    assert [rule["raw_pattern"] for rule in found] == [".github/workflows/**"]

    def drop_keyword_rules(rules):
        kept = [rule for rule in rules if rule["raw_pattern"] not in keyword_rules]
        assert kept
        rules[:] = kept

    def relabel_found_rule(rules):
        next(rule for rule in rules if rule["raw_pattern"] == ".github/workflows/**")["basis"] = "KEYWORD"

    def add_foreign_rule(rules):
        rules.append({"raw_pattern": "secrets/**", "basis": "COGNITIVE_MD", "ignore_case": False})

    mutations = [
        lambda policy: policy["thresholds"].__setitem__("large_pr_net_loc", 999),
        lambda policy: policy.__setitem__("policy_mode", "cognitive_md"),
        lambda policy: drop_keyword_rules(policy["critical_path_rules"]),
        lambda policy: relabel_found_rule(policy["critical_path_rules"]),
        lambda policy: add_foreign_rule(policy["critical_path_rules"]),
    ]
    for mutate in mutations:
        payload = copy.deepcopy(base)
        mutate(payload["effective_policy"])
        checkpoint.write_text(json.dumps(payload), encoding="utf-8")
        # Every change is refused with a fixed message; the mode change fails
        # the policy validation itself.
        with pytest.raises(
            PolicyConfigError, match="checkpoint (file is invalid|does not match this scan policy)"
        ):
            client(max_api_requests=100).scan(
                "acme/shop", heuristic_policy(), now=NOW, checkpoint_file=checkpoint
            )
