"""Offline tests for the VCS provider layer on recorded GitHub fixtures."""

from __future__ import annotations

import dataclasses
import json
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from firmsafe.ingest_github import GitHubClient
from firmsafe.models import ApiBudgetError, PolicyConfigError
from firmsafe.vcs.base import ChangedFile, NormalizedPR, VCSProvider
from firmsafe.vcs.github import GitHubProvider

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "github_provider.json"
BASE_URL = "https://api.example.test"
DIFF_MARKER = "SECRET_PROVIDER_DIFF_MARKER"

NOW = "2026-10-05T12:00:00Z"
SINCE = "2026-04-08T12:00:00Z"


class FixtureResponse:
    def __init__(self, payload, url: str, headers=None) -> None:
        self._body = json.dumps(payload).encode("utf-8")
        self.headers = dict(headers or {})
        self._url = url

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


class FixtureGitHub:
    """Answers requests from the recorded fixture responses."""

    def __init__(self, payload: dict) -> None:
        self.base_url = payload["base_url"]
        self.responses = payload["responses"]
        self.calls: list[tuple[str, str]] = []

    def install(self, monkeypatch: pytest.MonkeyPatch) -> "FixtureGitHub":
        def opened(opener, request, data=None, timeout=None):
            return self(request, timeout)

        monkeypatch.setattr(urllib.request.OpenerDirector, "open", opened)
        return self

    def __call__(self, request, timeout=None):
        url = request.full_url if hasattr(request, "full_url") else str(request)
        method = getattr(request, "get_method", lambda: "GET")()
        self.calls.append((method, url))
        parts = urllib.parse.urlsplit(url)
        query = parts.query
        for entry in self.responses:
            if entry["path"] != parts.path:
                continue
            expected_query = entry.get("query")
            if expected_query is not None and expected_query not in query:
                continue
            return FixtureResponse(entry["body"], url, headers={"Link": ""})
        raise AssertionError(f"unexpected fixture request {method} {url}")


@pytest.fixture
def recorded(monkeypatch: pytest.MonkeyPatch) -> FixtureGitHub:
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    fake = FixtureGitHub(payload)
    fake.install(monkeypatch)
    return fake


def make_provider(fake: FixtureGitHub) -> GitHubProvider:
    client = GitHubClient(base_url=BASE_URL, token="tok-secret", max_api_requests=100)
    return GitHubProvider("acme/shop", client=client)


def test_provider_implements_the_protocol_and_reads_metadata(recorded):
    provider = make_provider(recorded)
    assert isinstance(provider, VCSProvider)
    assert provider.detect_repo_metadata() == {"provider": "github", "default_branch": "main"}
    # The repository owner login in the recorded metadata is never returned.
    assert "acme-owner" not in json.dumps(provider.detect_repo_metadata())


def test_codeowners_patterns_and_tree_come_from_the_recorded_fixture(recorded):
    provider = make_provider(recorded)
    patterns, tree = provider.get_codeowners_and_tree()
    assert patterns == ["services/billing/"]
    assert "services/billing/charge.py" in tree and "docs/readme.md" in tree
    assert "billing-team" not in json.dumps(patterns)


def test_iter_merged_prs_builds_a_normalized_pr_and_scrubs_patches_by_default(recorded):
    provider = make_provider(recorded)
    items = list(provider.iter_merged_prs(SINCE, NOW, include_patches=False))
    # The unmerged PR 8 and its sub-resources are skipped.
    assert len(items) == 1
    pr = items[0]
    assert isinstance(pr, NormalizedPR)
    assert pr.raw_number == 7
    assert pr.is_bot is False
    assert pr.merged_at_utc == "2026-09-26T12:00:00Z"
    assert pr.last_push_at_utc == "2026-09-26T11:30:00Z"
    assert pr.first_review_at_utc == "2026-09-26T11:00:00Z"
    assert pr.first_approval_at_utc == "2026-09-26T11:00:00Z"
    assert pr.comment_count == 2
    assert pr.commits_after_first_review == 1
    assert len(pr.author_hmac) == 64 and len(pr.internal_ref_id) == 64
    assert pr.changed_files == (
        ChangedFile("services/billing/charge.py", "modified", 12, 3, None),
    )
    dumped = json.dumps(dataclasses.asdict(pr), default=str)
    for leaked in (
        "Alice",
        "Bob",
        "carol",
        "dave",
        "Dana",
        "dana@example.com",
        "a" * 40,
        "b" * 40,
        DIFF_MARKER,
        "RAW_SECRET",
        "BLOB_SECRET",
        "CONTENTS_SECRET",
        "Fix billing retry",
        "partial refunds",
    ):
        assert leaked not in dumped, leaked
    # No request touched the unmerged pull request.
    assert not any("/pulls/8/" in url for _method, url in recorded.calls)


def test_iter_merged_prs_keeps_patches_only_when_the_safe_lane_is_on(recorded):
    provider = make_provider(recorded)
    items = list(provider.iter_merged_prs(SINCE, NOW, include_patches=True))
    assert len(items) == 1
    file = items[0].changed_files[0]
    assert file.patch is not None and DIFF_MARKER in file.patch
    assert "RAW_SECRET" not in file.patch and "BLOB_SECRET" not in file.patch


def test_get_single_pr_uses_the_pull_request_endpoint(recorded):
    provider = make_provider(recorded)
    pr = provider.get_single_pr(7, include_patches=False)
    assert pr.raw_number == 7
    assert pr.changed_files[0].patch is None
    assert ("GET", f"{BASE_URL}/repos/acme/shop/pulls/7") in recorded.calls
    with pytest.raises(PolicyConfigError):
        provider.get_single_pr(0, include_patches=False)
    with pytest.raises(PolicyConfigError):
        provider.get_single_pr(True, include_patches=False)  # type: ignore[arg-type]


def test_provider_rejects_bad_windows_and_writes_bad_shas(recorded):
    provider = make_provider(recorded)
    with pytest.raises(PolicyConfigError):
        list(provider.iter_merged_prs("not-a-time", NOW, include_patches=False))
    with pytest.raises(PolicyConfigError):
        provider.set_commit_status_or_check("not-a-sha", "success", "title", "summary")


def test_provider_write_actions_stay_on_the_api_host_and_use_marker_dedup(monkeypatch):
    calls: list[tuple[str, str, object]] = []

    class WriteResponse(FixtureResponse):
        pass

    def opened(opener, request, data=None, timeout=None):
        url = request.full_url
        method = request.get_method()
        raw_body = data if data is not None else getattr(request, "data", None)
        body = json.loads(raw_body.decode("utf-8")) if raw_body else None
        calls.append((method, url, body))
        if method == "GET" and url.endswith("/issues/7/comments?per_page=100"):
            payload = [{"id": 55, "body": "<!-- firmsafe --> old"}]
        elif method == "GET" and url.endswith("/pulls/7/comments?per_page=100"):
            payload = []
        elif method == "GET" and url.endswith("/pulls/7") and "/pulls/7/" not in url:
            payload = {"head": {"sha": "c" * 40}}
        else:
            payload = {}
        return WriteResponse(payload, url, headers={"Link": ""})

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", opened)
    client = GitHubClient(base_url=BASE_URL, token="tok-secret", max_api_requests=100)
    provider = GitHubProvider("acme/shop", client=client)
    provider.upsert_summary_comment(7, "<!-- firmsafe -->", "body text")
    assert calls[0][0] == "GET" and calls[0][1].endswith("/issues/7/comments?per_page=100")
    assert calls[1][0] == "PATCH" and calls[1][1] == f"{BASE_URL}/repos/acme/shop/issues/comments/55"
    assert calls[1][2] == {"body": "<!-- firmsafe -->\nbody text"}
    provider.upsert_inline_comment(7, "services/billing/charge.py", 3, "<!-- firmsafe -->", "inline text")
    assert any(
        method == "POST"
        and url == f"{BASE_URL}/repos/acme/shop/pulls/7/comments"
        and body == {
            "body": "<!-- firmsafe -->\ninline text",
            "commit_id": "c" * 40,
            "path": "services/billing/charge.py",
            "line": 3,
            "side": "RIGHT",
        }
        for method, url, body in calls
    )
    provider.set_commit_status_or_check("c" * 40, "success", "FirmSafe", "summary")
    assert any(
        method == "POST" and url == f"{BASE_URL}/repos/acme/shop/statuses/{'c' * 40}"
        for method, url, _body in calls
    )
    # No call ever left the configured API host.
    assert all(url.startswith(BASE_URL + "/") for _method, url, _body in calls)
