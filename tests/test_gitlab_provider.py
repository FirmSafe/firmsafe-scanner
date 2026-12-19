"""Offline tests for the GitLab provider on GitLab.com and self-managed fixtures."""

from __future__ import annotations

import dataclasses
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from firmsafe import cli
from firmsafe import verify_export as ve
from firmsafe.models import ApiBudgetError, PolicyConfigError
from firmsafe.report import build_summary
from firmsafe.vcs.base import ChangedFile, NormalizedPR, VCSProvider
from firmsafe.vcs.gitlab import (
    GitLabClient,
    GitLabProvider,
    NoRedirect,
    parse_gitlab_time,
)
from firmsafe.metrics import compute_module_reports
from firmsafe.policy import policy_from_mapping

FIXTURES = Path(__file__).resolve().parent / "fixtures"
CLOUD = FIXTURES / "gitlab_com.json"
SELF_MANAGED = FIXTURES / "gitlab_self_managed.json"
CLOUD_TOKEN = "glpat-made-up-cloud-token"
JOB_TOKEN = "made-up-ci-job-token"
NOW = "2026-10-05T12:00:00Z"
SINCE = "2026-04-08T12:00:00Z"

POLICY_TEXT = """---
spec_version: "0.1"
policy_owner: "team"
window_days: 90
tiers:
  tier_2_critical:
    paths:
      - "services/billing/**"
---
# policy
"""

DEFAULT_HEADERS = {
    "RateLimit-Limit": "5000",
    "RateLimit-Remaining": "5000",
    "RateLimit-Reset": "1797241876",
}


class FixtureResponse:
    def __init__(self, payload, url: str, headers=None) -> None:
        self._body = json.dumps(payload).encode("utf-8")
        self.headers = dict(headers or {})
        self._url = url
        self.status = 200

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            piece, self._body = self._body, b""
        else:
            piece, self._body = self._body[:size], self._body[size:]
        return piece

    def geturl(self) -> str:
        return self._url

    def close(self) -> None:
        pass


def header(headers: dict, name: str):
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


class FakeGitLab:
    """Answers requests from a recorded fixture and records headers/calls."""

    def __init__(self, fixture: dict) -> None:
        self.fixture = fixture
        self.base_url = fixture["base_url"]
        self.project_path = fixture["project_path"]
        self.responses = fixture["responses"]
        self.headers = dict(DEFAULT_HEADERS)
        self.calls: list[tuple[str, str, dict, object]] = []
        self.fail: dict[str, int] = {}
        self.retry_after = False
        self.landed_host: str | None = None

    def install(self, monkeypatch: pytest.MonkeyPatch) -> "FakeGitLab":
        def opened(opener, request, data=None, timeout=None):
            return self(request, timeout)

        monkeypatch.setattr(urllib.request.OpenerDirector, "open", opened)
        return self

    def __call__(self, request, timeout=None):
        url = request.full_url if hasattr(request, "full_url") else str(request)
        method = request.get_method() if hasattr(request, "get_method") else "GET"
        headers = dict(getattr(request, "headers", {}))
        raw_body = getattr(request, "data", None)
        body = json.loads(raw_body.decode("utf-8")) if raw_body else None
        self.calls.append((method, url, headers, body))
        path = urllib.parse.urlsplit(url).path
        for needle, code in self.fail.items():
            if needle in path:
                raise urllib.error.HTTPError(url, code, "error", {}, None)
        response_headers = dict(self.headers)
        if self.retry_after:
            response_headers["Retry-After"] = "5"
        landed = self.landed_host + path if self.landed_host else None
        parts = urllib.parse.urlsplit(url)
        for entry in self.responses:
            if entry["path"] != parts.path:
                continue
            expected = entry.get("query")
            if expected is not None and expected not in parts.query:
                continue
            return FixtureResponse(entry["body"], landed or url, response_headers)
        raise AssertionError(f"unexpected GitLab fixture request {method} {url}")

    def paths(self) -> list[str]:
        return [urllib.parse.urlsplit(url).path for _m, url, _h, _b in self.calls]

    def calls_to(self, suffix: str) -> list[str]:
        return [path for path in self.paths() if path.endswith(suffix)]


def load_fixture(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(params=[CLOUD, SELF_MANAGED], ids=["gitlab-com", "self-managed"])
def gitlab(request, monkeypatch):
    payload = load_fixture(request.param)
    fake = FakeGitLab(payload).install(monkeypatch)
    return fake


def make_provider(fake: FakeGitLab, **kwargs) -> GitLabProvider:
    client = GitLabClient(
        base_url=fake.base_url,
        token=CLOUD_TOKEN,
        max_api_requests=kwargs.pop("max_api_requests", 100),
    )
    return GitLabProvider(fake.project_path, client=client, **kwargs)


def test_provider_reads_metadata_codeowners_and_tree_on_both_instances(gitlab):
    provider = make_provider(gitlab)
    assert isinstance(provider, VCSProvider)
    assert provider.detect_repo_metadata() == {"provider": "gitlab", "default_branch": "main"}
    patterns, tree = provider.get_codeowners_and_tree()
    assert patterns == ["services/billing/"]
    assert "services/billing/charge.py" in tree
    assert "docs/readme.md" in tree
    # Owners in CODEOWNERS and project metadata names stay out of the result.
    assert "billing-team" not in json.dumps(patterns)
    assert "shop" not in json.dumps(provider.detect_repo_metadata())


def test_iter_merged_prs_scrubs_diffs_and_pseudonymizes_on_both_instances(gitlab):
    provider = make_provider(gitlab)
    items = list(provider.iter_merged_prs(SINCE, NOW, include_patches=False))
    assert len(items) == 4
    pr = next(item for item in items if item.raw_number == 7)
    assert isinstance(pr, NormalizedPR)
    assert pr.is_bot is False
    assert pr.merged_at_utc == "2026-10-04T12:00:00Z"
    assert pr.last_push_at_utc == "2026-10-04T11:30:00Z"
    assert pr.first_review_at_utc == "2026-10-04T11:15:00Z"
    assert pr.first_approval_at_utc == "2026-10-04T11:15:00Z"
    assert pr.comment_count == 2
    assert pr.commits_after_first_review == 1
    assert len(pr.author_hmac) == 64 and len(pr.internal_ref_id) == 64
    file = pr.changed_files[0]
    assert file == ChangedFile("services/billing/charge.py", "modified", 2, 1, None)
    renamed = next(item for item in items if item.raw_number == 6)
    assert renamed.changed_files[0].path == "services/billing/new_charge.py"
    assert renamed.changed_files[0].status == "renamed"

    dumped = json.dumps(dataclasses.asdict(pr), default=str)
    marker = gitlab.fixture["diff_marker"]
    discussion_marker = gitlab.fixture["discussion_marker"]
    for leaked in (
        "alice-secret",
        "reviewer-7-secret",
        "commenter-7-secret",
        "talker-7-secret",
        marker,
        discussion_marker,
        "SYSTEM_NOTE",
        "DESCRIPTION_MUST_NOT_LEAK",
        "MR 7 title",
        "a" * 40,
        "b" * 40,
        "1" * 40,
        "2" * 40,
        "3" * 40,
    ):
        assert leaked not in dumped, leaked


def test_iter_merged_prs_keeps_patch_only_with_the_safe_lane_on(gitlab):
    provider = make_provider(gitlab)
    items = list(provider.iter_merged_prs(SINCE, NOW, include_patches=True))
    pr = next(item for item in items if item.raw_number == 7)
    file = pr.changed_files[0]
    assert file.patch is not None
    assert gitlab.fixture["diff_marker"] in file.patch


def test_get_single_pr_fetches_one_merge_request(gitlab):
    provider = make_provider(gitlab)
    pr = provider.get_single_pr(7, include_patches=False)
    assert pr.raw_number == 7
    assert pr.changed_files[0].patch is None
    with pytest.raises(PolicyConfigError):
        provider.get_single_pr(0, include_patches=False)
    with pytest.raises(PolicyConfigError):
        provider.get_single_pr(True, include_patches=False)  # type: ignore[arg-type]


def test_gitlab_scan_produces_the_same_verified_export_shape(tmp_path, gitlab, monkeypatch, capsys):
    monkeypatch.delenv("GITLAB_TOKEN", raising=False)
    monkeypatch.delenv("CI_JOB_TOKEN", raising=False)
    monkeypatch.delenv("GITLAB_API_URL", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    monkeypatch.setenv("GITLAB_API_URL", gitlab.base_url)
    monkeypatch.setenv("GITLAB_TOKEN", CLOUD_TOKEN)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "COGNITIVE.md").write_text(POLICY_TEXT, encoding="utf-8")
    code = cli.main(
        [
            "scan",
            "--provider",
            "gitlab",
            "--repo",
            gitlab.project_path,
            "--days",
            "90",
            "--out-json",
            "out.json",
            "--out-md",
            "out.md",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0, captured.err
    summary_path = tmp_path / "out.json"
    assert ve.verify_file(summary_path) == 0
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert set(summary) == ve.ROOT_KEYS
    assert summary["repo_overview"]["total_merged_prs_analyzed"] == 4
    assert summary["repo_overview"]["tier_2_merged_prs"] == 3
    assert summary["tier_2_modules"] == [
        {
            "module_path": "services/billing",
            "status": "SUPPRESSED_LOW_SAMPLE",
            "basis": "COGNITIVE_MD",
        }
    ]
    outputs = summary_path.read_text() + (tmp_path / "out.md").read_text()
    for leaked in (
        CLOUD_TOKEN,
        "alice-secret",
        "reviewer-7-secret",
        gitlab.fixture["diff_marker"],
        gitlab.fixture["discussion_marker"],
        "DESCRIPTION_MUST_NOT_LEAK",
    ):
        assert leaked not in outputs, leaked
    assert captured.out.startswith("[FIRMSAFE-VERIFY-PASS]")
    # The non-Tier-2 request only fetched its changes; it skipped the other resources.
    non_tier2 = urllib.parse.quote(gitlab.project_path, safe="")
    changes_paths = gitlab.calls_to(f"/projects/{non_tier2}/merge_requests/4/changes")
    assert len(changes_paths) == 1
    assert gitlab.calls_to(f"/projects/{non_tier2}/merge_requests/4/approvals") == []


def test_gitlab_scan_result_builds_the_same_summary_without_the_cli(gitlab):
    provider = make_provider(gitlab)
    result = provider.scan(
        policy_from_mapping(
            {
                "spec_version": "0.1",
                "policy_owner": "team",
                "window_days": 90,
                "tiers": {"tier_2_critical": {"paths": ["services/billing/**"]}},
            }
        ),
        now=parse_gitlab_time(NOW, "now"),
    )
    reports = compute_module_reports(
        result.records, result.policy, result.metrics_cutoff, result.privacy_cutoff
    )
    summary = build_summary(result, reports)
    assert set(summary) == {
        "schema_version",
        "generated_at_utc",
        "window_days",
        "policy_mode",
        "privacy_policy",
        "repo_overview",
        "tier_2_modules",
    }
    assert json.dumps(summary)


@pytest.mark.parametrize(
    "fixture_path, env_name, header_name",
    [(CLOUD, "GITLAB_TOKEN", "private-token"), (SELF_MANAGED, "CI_JOB_TOKEN", "job-token")],
    ids=["gitlab-com", "self-managed"],
)
def test_check_pr_cli_works_for_cloud_and_self_managed(
    fixture_path, env_name, header_name, tmp_path, monkeypatch, capsys
):
    payload = load_fixture(fixture_path)
    fake = FakeGitLab(payload).install(monkeypatch)
    for key in (
        "GITLAB_TOKEN",
        "CI_JOB_TOKEN",
        "GITLAB_API_URL",
        "GITHUB_TOKEN",
        "GITHUB_API_URL",
        "GITHUB_REPOSITORY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GITLAB_API_URL", fake.base_url)
    token = CLOUD_TOKEN if env_name == "GITLAB_TOKEN" else JOB_TOKEN
    monkeypatch.setenv(env_name, token)
    monkeypatch.chdir(tmp_path)
    code = cli.main(
        [
            "check-pr",
            "--provider",
            "gitlab",
            "--repo",
            fake.project_path,
            "--pr",
            "7",
            "--heuristic-tiers",
            "--lanes",
            "safe,yours",
            "--out-json",
            "summary.json",
            "--out-md",
            "report.md",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert (tmp_path / "summary.json").exists() and (tmp_path / "report.md").exists()
    assert ve.verify_file(tmp_path / "summary.json") == 0
    assert token not in captured.out + captured.err
    assert (tmp_path / "report.md").read_text(encoding="utf-8").count(token) == 0
    encoded = urllib.parse.quote(fake.project_path, safe="")
    assert any(path.endswith(f"/projects/{encoded}/merge_requests/7") for path in fake.paths())
    assert any(path.endswith(f"/projects/{encoded}/merge_requests/7/changes") for path in fake.paths())
    assert fake.calls
    for _method, _url, headers, _body in fake.calls:
        assert header(headers, header_name) == token


def test_inline_comment_request_matches_gitlab_api_v4_payload(monkeypatch):
    payload = load_fixture(CLOUD)
    calls: list[tuple[str, str, object]] = []

    def opened(opener, request, data=None, timeout=None):
        url = request.full_url
        method = request.get_method()
        raw = getattr(request, "data", None)
        body = json.loads(raw.decode("utf-8")) if raw else None
        calls.append((method, url, body))
        if method == "GET" and url.endswith("/merge_requests/7/discussions?per_page=100"):
            result = []
        elif method == "GET" and url.endswith("/merge_requests/7/changes"):
            for entry in payload["responses"]:
                if entry["path"].endswith("/merge_requests/7/changes"):
                    result = entry["body"]
                    break
        else:
            result = {}
        return FixtureResponse(result, url, DEFAULT_HEADERS)

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", opened)
    client = GitLabClient(base_url=payload["base_url"], token=CLOUD_TOKEN)
    provider = GitLabProvider(payload["project_path"], client=client)
    provider.upsert_inline_comment(
        7, "services/billing/charge.py", 3, "<!-- firmsafe -->", "inline body"
    )
    post = next(call for call in calls if call[0] == "POST")
    assert post[1] == (
        f"{payload['base_url']}/projects/{urllib.parse.quote(payload['project_path'], safe='')}"
        "/merge_requests/7/discussions"
    )
    assert post[2] == {
        "body": "<!-- firmsafe -->\ninline body",
        "position": {
            "position_type": "text",
            "base_sha": "1" * 40,
            "start_sha": "2" * 40,
            "head_sha": "3" * 40,
            "new_path": "services/billing/charge.py",
            "new_line": 3,
        },
    }


def test_token_stays_on_the_configured_host_and_redirects_carry_no_requests(monkeypatch):
    sent = []
    with monkeypatch.context() as context:
        context.setattr(
            urllib.request.OpenerDirector,
            "open",
            lambda opener, request, data=None, timeout=None: sent.append(request.full_url),
        )
        client = GitLabClient(base_url="https://gitlab.example.test/api/v4", token=CLOUD_TOKEN)
        assert CLOUD_TOKEN not in repr(client)
        with pytest.raises(ApiBudgetError, match="another host"):
            client._request("GET", "https://evil.example/steal")
        assert sent == []

    class Redirecting(urllib.request.BaseHandler):
        handler_order = 100

        def http_open(self, req):
            import io
            import urllib.response

            headers = {
                "Location": "http://evil.example/steal",
                "location": "http://evil.example/steal",
            }
            response = urllib.response.addinfourl(io.BytesIO(b""), headers, req.full_url, 302)
            response.msg = "Found"
            return response

    seen = []

    class Recording(Redirecting):
        def http_open(self, req):
            seen.append(dict(req.headers))
            return super().http_open(req)

    client = GitLabClient(base_url="http://gitlab.example.test/api/v4", token=CLOUD_TOKEN)
    assert any(isinstance(handler, NoRedirect) for handler in client._opener.handlers)
    client._opener = urllib.request.build_opener(NoRedirect(), Recording())
    with pytest.raises(ApiBudgetError, match="HTTP 302") as caught:
        client._request("GET", "http://gitlab.example.test/api/v4/projects")
    assert CLOUD_TOKEN not in str(caught.value)
    assert seen and header(seen[0], "private-token") == CLOUD_TOKEN
    assert all("evil.example" not in url for url in seen)


def test_rate_limit_remaining_and_retry_after_abort_without_waiting(tmp_path, monkeypatch, capsys):
    payload = load_fixture(CLOUD)
    fake = FakeGitLab(payload).install(monkeypatch)
    fake.headers["RateLimit-Remaining"] = "10"

    def no_sleep(seconds):
        raise AssertionError("time.sleep must never be called on rate limits")

    monkeypatch.setattr("time.sleep", no_sleep)
    client = GitLabClient(base_url=fake.base_url, token=CLOUD_TOKEN)
    provider = GitLabProvider(fake.project_path, client=client)
    policy = policy_from_mapping(
        {
            "spec_version": "0.1",
            "policy_owner": "team",
            "window_days": 90,
            "tiers": {"tier_2_critical": {"paths": ["services/billing/**"]}},
        }
    )
    with pytest.raises(ApiBudgetError, match=r"Insufficient GitLab API quota remaining \(10 < 50\)"):
        provider.scan(policy, now=parse_gitlab_time(NOW, "now"))
    assert client.requests_used == 1
    assert fake.calls_to(f"/projects/{urllib.parse.quote(fake.project_path, safe='')}/merge_requests")

    # Retry-After ends the run immediately, also without waiting.
    fake.headers["RateLimit-Remaining"] = "5000"
    fake.retry_after = True
    client = GitLabClient(base_url=fake.base_url, token=CLOUD_TOKEN)
    with pytest.raises(ApiBudgetError, match="asked the scan to slow down"):
        client._get_page(f"{fake.base_url}/projects/{urllib.parse.quote(fake.project_path, safe='')}")


def test_gitlab_rate_limit_exits_4_through_the_cli(tmp_path, monkeypatch, capsys):
    payload = load_fixture(CLOUD)
    fake = FakeGitLab(payload).install(monkeypatch)
    fake.headers["RateLimit-Remaining"] = "0"
    monkeypatch.delenv("GITLAB_TOKEN", raising=False)
    monkeypatch.delenv("CI_JOB_TOKEN", raising=False)
    monkeypatch.setenv("GITLAB_API_URL", fake.base_url)
    monkeypatch.setenv("GITLAB_TOKEN", CLOUD_TOKEN)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "COGNITIVE.md").write_text(POLICY_TEXT, encoding="utf-8")
    code = cli.main(
        ["scan", "--provider", "gitlab", "--repo", fake.project_path, "--out-json", "s.json", "--out-md", "r.md"]
    )
    captured = capsys.readouterr()
    assert code == 4
    assert captured.out == ""
    assert captured.err.strip().splitlines()[-1].startswith("[FIRMSAFE-API] Insufficient GitLab API quota")
    assert CLOUD_TOKEN not in captured.out + captured.err
    assert not (tmp_path / "s.json").exists() and not (tmp_path / "r.md").exists()


def test_gitlab_scan_checkpoint_resume_continues_without_listing_again(tmp_path, monkeypatch):
    payload = load_fixture(CLOUD)
    fake = FakeGitLab(payload).install(monkeypatch)
    policy = policy_from_mapping(
        {
            "spec_version": "0.1",
            "policy_owner": "team",
            "window_days": 90,
            "tiers": {"tier_2_critical": {"paths": ["services/billing/**"]}},
        }
    )
    checkpoint = tmp_path / "cp.json"
    provider = GitLabProvider(
        fake.project_path,
        client=GitLabClient(
            base_url=fake.base_url, token=CLOUD_TOKEN, max_api_requests=3
        ),
        policy=policy,
    )
    with pytest.raises(ApiBudgetError):
        provider.scan(policy, now=parse_gitlab_time(NOW, "now"), checkpoint_file=checkpoint)
    saved = json.loads(checkpoint.read_text(encoding="utf-8"))
    assert saved["provider"] == "gitlab"
    assert saved["phase"] == "fetching"
    raw = checkpoint.read_text(encoding="utf-8")
    assert CLOUD_TOKEN not in raw
    assert payload["diff_marker"] not in raw
    assert payload["discussion_marker"] not in raw
    calls_before = len(fake.calls)

    resumed = GitLabProvider(
        fake.project_path,
        client=GitLabClient(
            base_url=fake.base_url, token=CLOUD_TOKEN, max_api_requests=100
        ),
        policy=policy,
    ).scan(policy, now=parse_gitlab_time(NOW, "now"), checkpoint_file=checkpoint)
    assert not checkpoint.exists()
    assert len(resumed.records) == 3
    assert resumed.total_merged_prs_analyzed == 4
    assert resumed.tier_2_merged_prs == 3
    encoded = urllib.parse.quote(fake.project_path, safe="")
    resumed_paths = [
        urllib.parse.urlsplit(url).path for _m, url, _h, _b in fake.calls[calls_before:]
    ]
    assert not any(
        path.endswith(f"/projects/{encoded}/merge_requests") for path in resumed_paths
    )


def gitlab_v2_policy(notes: str = "Policy context notes for the resumed GitLab scan."):
    return policy_from_mapping(
        {
            "schema_version": "0.2.0",
            "mode": "internal",
            "policy_owner": "team",
            "org_profile": {
                "region": "EU",
                "sector": "fintech",
                "data_classes": ["pii"],
                "frameworks": ["ISO_27001_2022", "SOC_2", "GDPR"],
            },
            "tier_2_paths": ["services/billing/**"],
            "oversight": {
                "enabled": True,
                "window_days": 90,
                "compare_previous_window": True,
                "large_pr_min_net_loc": 150,
                "fast_approval_max_min": 2.5,
                "min_contributors_k": 4,
                "min_large_prs_n": 5,
                "contributor_window_days": 180,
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
        },
        notes=notes,
    )


def test_gitlab_scan_checkpoint_resume_keeps_the_complete_policy(tmp_path, gitlab):
    policy = gitlab_v2_policy()
    checkpoint = tmp_path / "cp-v2.json"
    with pytest.raises(ApiBudgetError):
        make_provider(gitlab, max_api_requests=3, policy=policy).scan(
            policy, now=parse_gitlab_time(NOW, "now"), checkpoint_file=checkpoint
        )
    saved = json.loads(checkpoint.read_text(encoding="utf-8"))
    assert saved["effective_policy"]["org_profile"]["frameworks"] == [
        "ISO_27001_2022",
        "SOC_2",
        "GDPR",
    ]
    assert saved["effective_policy"]["oversight"]["compare_previous_window"] is True

    resumed = make_provider(gitlab, max_api_requests=100, policy=policy).scan(
        policy, now=parse_gitlab_time(NOW, "now"), checkpoint_file=checkpoint
    )
    assert not checkpoint.exists()
    assert resumed.policy.schema_version == policy.schema_version
    assert resumed.policy.mode == policy.mode
    assert resumed.policy.org_profile == policy.org_profile
    assert resumed.policy.oversight == policy.oversight
    assert resumed.policy.yours_ip_hygiene == policy.yours_ip_hygiene
    assert resumed.policy.safe_compliance == policy.safe_compliance
    assert resumed.policy.lanes == policy.lanes
    assert resumed.policy.context_notes == policy.context_notes


def test_gitlab_resume_refuses_a_tampered_effective_policy(tmp_path, gitlab):
    policy = gitlab_v2_policy()
    checkpoint = tmp_path / "cp-tampered.json"
    with pytest.raises(ApiBudgetError):
        make_provider(gitlab, max_api_requests=3, policy=policy).scan(
            policy, now=parse_gitlab_time(NOW, "now"), checkpoint_file=checkpoint
        )
    base = json.loads(checkpoint.read_text(encoding="utf-8"))
    mutations = [
        lambda effective: effective["privacy"].__setitem__("min_large_prs_n", 3),
        lambda effective: effective["oversight"].__setitem__(
            "compare_previous_window", False
        ),
        lambda effective: effective["org_profile"].__setitem__("frameworks", ["DORA"]),
        lambda effective: effective["tier_2_rules"][0].__setitem__(
            "raw_pattern", "services/other/**"
        ),
    ]
    for mutate in mutations:
        payload = json.loads(json.dumps(base))
        mutate(payload["effective_policy"])
        checkpoint.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(PolicyConfigError, match="does not match this scan policy"):
            make_provider(gitlab, max_api_requests=100, policy=policy).scan(
                policy, now=parse_gitlab_time(NOW, "now"), checkpoint_file=checkpoint
            )


@pytest.mark.parametrize(
    "url",
    [
        "https://user:secret@gitlab.example.test/api/v4",
        "https://user@gitlab.example.test/api/v4",
    ],
)
def test_gitlab_api_url_with_credentials_is_refused_without_echo(url):
    with pytest.raises(PolicyConfigError) as caught:
        GitLabClient(base_url=url, token=CLOUD_TOKEN)
    message = str(caught.value)
    assert message == "GITLAB_API_URL must be a base URL without a user name or password"
    assert "secret" not in message
    assert "gitlab.example.test" not in message
    assert url not in message


def test_gitlab_ci_template_runs_check_pr_and_verify_export():
    import yaml

    template = yaml.safe_load(
        (Path(__file__).resolve().parents[1] / "templates" / "firmsafe.gitlab-ci.yml").read_text(
            encoding="utf-8"
        )
    )
    assert ".firmsafe_base" in template
    ref = template[".firmsafe_base"]["variables"]["FIRMSAFE_VERSION"]
    assert len(ref) == 40 and all(char in "0123456789abcdef" for char in ref)
    job = template["firmsafe_pr_compliance"]
    assert job["extends"] == ".firmsafe_base"
    assert any("merge_request_event" in rule.get("if", "") for rule in job["rules"])
    script = "\n".join(job["script"])
    assert "firmsafe check-pr --provider gitlab" in script
    assert "firmsafe verify-export firmsafe-summary.json" in script
    # The template default installs a release without the render command, so the
    # step must be skipped there instead of failing the job.
    assert (
        "if firmsafe render --help > /dev/null 2>&1; then "
        "firmsafe render firmsafe-summary.json -o firmsafe-dashboard.html; fi" in script
    )
    assert script.index("firmsafe verify-export") < script.index("firmsafe render")
    assert "firmsafe-summary.json" in job["artifacts"]["paths"]
    assert "firmsafe-report.md" in job["artifacts"]["paths"]
    assert "firmsafe-dashboard.html" in job["artifacts"]["paths"]
