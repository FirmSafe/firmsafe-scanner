"""Offline tests for the GitHub client: preflight, request budget, aborts and diff scrubbing.

Every request is answered by a fake opener (``urllib.request.OpenerDirector.open``).
fixture in conftest.py blocks real sockets.
"""

from __future__ import annotations

import base64
import dataclasses
import http.client
import math
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import utc
from firmsafe import ingest_github
from firmsafe.ingest_github import GitHubClient, parse_github_time, split_repo_slug
from firmsafe.models import ApiBudgetError, FileStat, PolicyConfigError
from firmsafe.policy import heuristic_policy, policy_from_mapping

NOW = utc("2026-10-05T12:00:00")
SECRET = "tok-secret-DO-NOT-LOG"
MARKER = "SECRET_DIFF_CONTENT"
URL_MARKER = "SECRET_URL_CONTENT"

POLICY = policy_from_mapping(
    {
        "spec_version": "0.1",
        "policy_owner": "team",
        "window_days": 90,
        "critical_paths": ["services/billing/**"],
        "exclusions": {"bot_authors": ["renovate"]},
    }
)


def iso(value) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def api_file(filename: str, additions: int = 150, deletions: int = 150, status: str = "modified") -> dict:
    return {
        "filename": filename,
        "additions": additions,
        "deletions": deletions,
        "status": status,
        "patch": f"@@ -1,2 +1,2 @@\n+{MARKER}",
        "raw_url": f"https://example.invalid/{URL_MARKER}",
        "blob_url": f"https://example.invalid/blob/{URL_MARKER}",
        "contents_url": f"https://example.invalid/contents/{URL_MARKER}",
    }


def api_pr(
    number: int,
    author: str = "alice",
    kind: str = "User",
    merged=None,
    updated=None,
    files=None,
    reviews=None,
    comments=None,
    commits=None,
    labels: tuple[str, ...] = (),
    issue_comments=None,
) -> dict:
    merged_at = NOW - timedelta(hours=1) if merged is None else merged
    return {
        "number": number,
        "user": {"login": author, "type": kind},
        "created_at": iso(merged_at - timedelta(hours=2)),
        "merged_at": iso(merged_at),
        "updated_at": iso(merged_at if updated is None else updated),
        "labels": [{"name": name} for name in labels],
        "files": [{"filename": "docs/readme.md", "additions": 1, "deletions": 0}] if files is None else files,
        "reviews": [] if reviews is None else reviews,
        "comments": [] if comments is None else comments,
        # Comments in the conversation, served by the issue endpoint.
        "issue_comments": [] if issue_comments is None else issue_comments,
        "commits": [] if commits is None else commits,
    }


def issue_comment(author: str = "erin", kind: str = "User", when=None, body: str = "Can you explain the retry rule here?") -> dict:
    """A comment in the conversation of a pull request, as the issue endpoint returns it."""
    return {
        "user": {"login": author, "type": kind},
        "created_at": iso(NOW - timedelta(hours=3) if when is None else when),
        "updated_at": iso(NOW - timedelta(hours=3) if when is None else when),
        "body": body,
    }


def codeowners_document(text: str) -> dict:
    """A contents-API file record, as GitHub returns it: base64 text."""
    return {
        "type": "file",
        "encoding": "base64",
        "size": len(text.encode()),
        "content": base64.b64encode(text.encode()).decode(),
    }


def unmerged(number: int, author: str = "alice") -> dict:
    pr = api_pr(number, author=author)
    pr["merged_at"] = None
    return pr


class FakeResponse:
    def __init__(self, payload, url: str, link: str = "", landed: str | None = None, headers=None) -> None:
        self._body = json.dumps(payload).encode("utf-8")
        self.headers = dict(headers or {})
        if link:
            self.headers["Link"] = link
        self._url = landed or url
        self.status = 200

    def read(self, size: int = -1) -> bytes:
        # Like a real response, each read consumes what it returns.
        if size is None or size < 0:
            piece, self._body = self._body, b""
        else:
            piece, self._body = self._body[:size], self._body[size:]
        return piece

    def geturl(self) -> str:
        return self._url

    def close(self) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        pass


class FakeGitHub:
    """Answers the exact URLs the client builds; records every call."""

    # A full hour of GitHub's quota for the endpoints a scan uses.
    FULL_QUOTA = {
        "x-ratelimit-limit": "5000",
        "x-ratelimit-remaining": "5000",
        "x-ratelimit-reset": str(int((NOW + timedelta(minutes=30)).timestamp())),
    }

    def __init__(self, prs: list[dict], page_size: int = 100) -> None:
        self.prs = {pr["number"]: pr for pr in prs}
        self.page_size = page_size
        self.calls: list[tuple[str, dict]] = []
        self.fail: dict[str, int] = {}
        self.land_on_other_host: set[str] = set()
        self.next_link_override: str | None = None
        self.raw_body: str | None = None
        # The quota headers of every response, named as GitHub sends them.
        self.quota_headers: dict[str, str] = dict(self.FULL_QUOTA)
        # True makes every answer report one request fewer, as GitHub does.
        self.count_quota = False
        # No-setup discovery: None means the endpoint answers 404.
        self.repository: dict | None = None
        self.branch_rules: list | None = None
        self.tree: dict | None = None
        self.contents: dict[str, dict] = {}

    def set_quota(self, remaining: int, limit: int = 5000) -> None:
        self.quota_headers["x-ratelimit-limit"] = str(limit)
        self.quota_headers["x-ratelimit-remaining"] = str(remaining)

    def install(self, monkeypatch: pytest.MonkeyPatch) -> "FakeGitHub":
        def opened(opener, request, data=None, timeout=None):
            assert data is None, "the client sends nothing but GET requests"
            return self(request, timeout)

        monkeypatch.setattr(urllib.request.OpenerDirector, "open", opened)
        return self

    def paths(self) -> list[str]:
        return [urllib.parse.urlsplit(url).path for url, _ in self.calls]

    def calls_to(self, suffix: str) -> list[str]:
        return [path for path in self.paths() if path.endswith(suffix)]

    def __call__(self, request, timeout=None):
        url = request.full_url if hasattr(request, "full_url") else str(request)
        headers = dict(getattr(request, "headers", {}))
        self.calls.append((url, headers))
        path = urllib.parse.urlsplit(url).path
        for needle, code in self.fail.items():
            if needle in path:
                raise urllib.error.HTTPError(url, code, "error", {}, None)
        landed = "https://evil.example" + path if path in self.land_on_other_host else None
        headers = dict(self.quota_headers)
        if self.count_quota:
            headers["x-ratelimit-remaining"] = str(int(headers["x-ratelimit-remaining"]) - len(self.calls))
        if path == "/probe":
            # An empty answer for tests that need one request of any kind.
            return FakeResponse([], url, landed=landed, headers=headers)
        if path == "/rate_limit":
            # The endpoint exists for tests of a stray request only; a scan must never call it.
            return FakeResponse({"resources": {"core": {"remaining": 1}}}, url, landed=landed, headers=headers)
        prefix = "/repos/acme/shop"
        if path == prefix:
            return self._found(self.repository, url, headers)
        special = re.fullmatch(re.escape(prefix) + r"/(rules/branches|git/trees)/([^/]+)", path)
        if special:
            payload = self.branch_rules if special.group(1) == "rules/branches" else self.tree
            return self._found(payload, url, headers)
        contents = re.fullmatch(re.escape(prefix) + r"/contents/(.+)", path)
        if contents:
            return self._found(self.contents.get(urllib.parse.unquote(contents.group(1))), url, headers)
        conversation = re.fullmatch(r"/repos/([^/]+)/([^/]+)/issues/(\d+)/comments", path)
        if conversation:
            assert conversation.group(1, 2) == ("acme", "shop")
            assert urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["per_page"] == ["100"]
            return FakeResponse(self.prs[int(conversation.group(3))]["issue_comments"], url, headers=headers)
        match = re.fullmatch(r"/repos/([^/]+)/([^/]+)/pulls(?:/(\d+)/([a-z]+))?", path)
        assert match, f"unexpected URL {url}"
        owner, repo, number, resource = match.groups()
        assert (owner, repo) == ("acme", "shop")
        if number is None:
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            assert query["state"] == ["closed"]
            assert query["sort"] == ["updated"]
            assert query["direction"] == ["desc"]
            page = int(query.get("page", ["1"])[0])
            items = sorted(self.prs.values(), key=lambda pr: pr["updated_at"], reverse=True)
            chunk = items[(page - 1) * self.page_size : page * self.page_size]
            link = ""
            if self.next_link_override is not None:
                link = self.next_link_override
            elif page * self.page_size < len(items):
                link = f'<{self._page_url(url, page + 1)}>; rel="next"'
            return FakeResponse(chunk, url, link, headers=headers)
        data = self.prs[int(number)][resource]
        response = FakeResponse(data, url, landed=landed, headers=headers)
        if self.raw_body is not None and resource == "files":
            response._body = self.raw_body.encode("utf-8")
        return response

    @staticmethod
    def _found(payload, url: str, headers=None):
        if payload is None:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        return FakeResponse(payload, url, headers=headers)

    @staticmethod
    def _page_url(url: str, page: int) -> str:
        parts = urllib.parse.urlsplit(url)
        query = dict(urllib.parse.parse_qsl(parts.query))
        query["page"] = str(page)
        return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))


@pytest.fixture
def github(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    fake = FakeGitHub([])
    fake.install(monkeypatch)
    yield fake


def make_client(**kwargs) -> GitHubClient:
    settings = {"base_url": "https://api.example.test", "token": SECRET} | kwargs
    return GitHubClient(**settings)


def one_request(scanner: GitHubClient):
    """Make one request through the whole request path of the client.

    The tests on failures and time limits need one request and nothing else.
    Any path on the API host serves here.
    """
    return scanner._get_page("https://api.example.test/probe")


# --- Quota check and budget --------------------------------------------------


def test_scan_aborts_when_the_endpoints_in_use_report_too_little_quota(github):
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    github.set_quota(10)
    scanner = make_client()
    with pytest.raises(ApiBudgetError, match=r"Insufficient GitHub API quota remaining \(10 < 50\)"):
        scanner.scan("acme/shop", POLICY, now=NOW)
    # The listing is the only request: no file, review, comment or commit was fetched.
    assert scanner.requests_used == 1
    assert github.paths() == ["/repos/acme/shop/pulls"]


def test_quota_threshold_follows_the_budget(github):
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    github.set_quota(49)
    with pytest.raises(ApiBudgetError, match=r"Insufficient GitHub API quota remaining \(49 < 50\)"):
        make_client().scan("acme/shop", POLICY, now=NOW)
    github.set_quota(50)
    assert len(make_client().scan("acme/shop", POLICY, now=NOW).records) == 1
    github.set_quota(5)
    # A budget of 5 lowers the threshold to 5, so the scan starts and then stops at the budget.
    with pytest.raises(ApiBudgetError, match="budget of 5 requests is exhausted"):
        make_client(max_api_requests=5).scan("acme/shop", POLICY, now=NOW)
    github.set_quota(4)
    with pytest.raises(ApiBudgetError, match=r"Insufficient GitHub API quota remaining \(4 < 5\)"):
        make_client(max_api_requests=5).scan("acme/shop", POLICY, now=NOW)


def test_quota_comes_from_the_response_headers_of_the_scan_and_never_from_the_rate_limit_endpoint(github):
    # The endpoint would answer 1 request left; the headers of the scan's own
    # requests say the quota is full. GitHub documents the headers as the source
    # to rely on, and the scan never asks the endpoint.
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert len(result.records) == 1
    assert "/rate_limit" not in github.paths()
    assert make_client(max_api_requests=5).check_rate_limit() is None


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"x-ratelimit-limit": "5000", "x-ratelimit-remaining": "many"},
        {"x-ratelimit-limit": "5000", "x-ratelimit-remaining": "10.5", "x-ratelimit-reset": "1797241876"},
        {"x-ratelimit-limit": "5000", "x-ratelimit-remaining": "-1", "x-ratelimit-reset": "1797241876"},
        {"x-ratelimit-limit": "5" * 20, "x-ratelimit-remaining": "4" * 20, "x-ratelimit-reset": "1797241876"},
        {"x-ratelimit-limit": "5000\r\nx-injected: 1", "x-ratelimit-remaining": "10", "x-ratelimit-reset": "1"},
        {"x-ratelimit-limit": "5000", "x-ratelimit-remaining": "10", "x-ratelimit-reset": None},
    ],
)
def test_unusable_quota_headers_are_ignored_and_never_printed(github, headers):
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    github.quota_headers = dict(headers)
    scanner = make_client()
    warnings = []
    result = scanner.scan("acme/shop", POLICY, now=NOW, warn=warnings.append)
    assert len(result.records) == 1  # nothing is known about the quota, so nothing blocks the scan
    assert scanner.rate_limit is None
    assert warnings == []


def test_the_quota_numbers_are_those_of_the_latest_response(github):
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    github.count_quota = True  # like GitHub: every answer reports one request fewer
    scanner = make_client()
    result = scanner.scan("acme/shop", POLICY, now=NOW)
    assert result.requests_used == 6
    assert scanner.rate_limit == ingest_github.RateLimit(
        5000, 4994, int(FakeGitHub.FULL_QUOTA["x-ratelimit-reset"])
    )

def test_request_budget_is_a_hard_cap(github):
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    scanner = make_client(max_api_requests=5)
    # 1 preflight + 1 listing + files + reviews + comments = 5; commits is request 6.
    with pytest.raises(ApiBudgetError, match="budget of 5 requests is exhausted"):
        scanner.scan("acme/shop", POLICY, now=NOW)
    assert scanner.requests_used == 5
    assert len(github.calls) == 5
    assert github.calls_to("/commits") == []


def test_budget_cap_never_sends_the_sixth_request(github):
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    scanner = make_client(max_api_requests=5)
    try:
        scanner.scan("acme/shop", POLICY, now=NOW)
    except ApiBudgetError:
        pass
    assert all("/commits" not in path for path in github.paths())


def test_scan_runs_with_a_generous_budget(github):
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert result.requests_used == 6
    assert result.total_merged_prs_analyzed == 1


@pytest.mark.parametrize("code", [401, 403, 404, 429, 500, 502])
def test_http_errors_abort_immediately_without_sleeping(monkeypatch, github, code):
    def no_sleep(seconds):
        raise AssertionError(f"time.sleep({seconds}) must never be called")

    monkeypatch.setattr("time.sleep", no_sleep)
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    github.fail = {"/commits": code}
    scanner = make_client()
    with pytest.raises(ApiBudgetError, match=f"HTTP {code}") as caught:
        scanner.scan("acme/shop", POLICY, now=NOW)
    assert SECRET not in str(caught.value)
    assert not hasattr(ingest_github, "time"), "the client must not import time at all"
    # The abort happens on the failing request; nothing is retried.
    assert len(github.calls_to("/commits")) == 1


def test_network_failure_aborts(monkeypatch):
    def urlopen(request, timeout=None):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", lambda opener, request, data=None, timeout=None: urlopen(request))
    with pytest.raises(ApiBudgetError, match="could not be reached"):
        one_request(make_client())


def test_unreadable_json_aborts(monkeypatch):
    def broken(request, timeout=None):
        response = FakeResponse({}, request.full_url)
        response._body = b"<html>not json"
        return response

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", lambda opener, request, data=None, timeout=None: broken(request))
    with pytest.raises(ApiBudgetError, match="unreadable JSON"):
        one_request(make_client())


def test_redirects_to_another_host_are_refused(github):
    github.land_on_other_host = {"/probe"}
    with pytest.raises(ApiBudgetError, match="another host"):
        one_request(make_client())


@pytest.mark.parametrize(
    "link",
    [
        '<https://api.example.test/page\t2>; rel="next"',
        '<https://api.example.test/probe\r\nAuthorization: x>; rel="next"',
        '<https://api.example.test/a b>; rel="next"',
        '<https://api.example.test/\u2028>; rel="next"',
    ],
)
def test_unusable_pagination_links_abort_with_fixed_text(github, link):
    github.page_size = 1
    github.prs = {1: unmerged(1), 2: unmerged(2)}
    github.next_link_override = link
    scanner = make_client()
    with pytest.raises(ApiBudgetError) as caught:
        scanner.scan("acme/shop", POLICY, now=NOW)
    text = str(caught.value)
    assert text in ("GitHub API pagination returned an unusable link", "GitHub API could not be reached")
    assert text.startswith("GitHub API pagination")
    assert "Authorization" not in text and "page" not in text


def test_pagination_links_to_another_host_are_refused(github):
    github.prs = {1: unmerged(1), 2: unmerged(2)}
    github.page_size = 1
    github.next_link_override = '<https://evil.example/steal>; rel="next"'
    scanner = make_client()
    with pytest.raises(ApiBudgetError, match="pagination pointed at another host"):
        scanner.scan("acme/shop", POLICY, now=NOW)
    assert all(url.startswith("https://api.example.test/") for url, _ in github.calls)


def test_client_opener_never_follows_redirects(monkeypatch):
    import io
    import urllib.response

    # A real urllib handler chain (no sockets): the API "answers" 302 to another host.
    served = []

    class Redirecting(urllib.request.BaseHandler):
        handler_order = 100  # answer before urllib's real HTTP handler

        def http_open(self, req):
            served.append(req.full_url)
            # http.client headers are case-insensitive; the plain dict needs both spellings.
            headers = {"Location": "http://evil.example/steal", "location": "http://evil.example/steal"}
            response = urllib.response.addinfourl(io.BytesIO(b""), headers, req.full_url, 302)
            response.msg = "Found"  # what http.client sets after opening
            return response

    scanner = make_client(base_url="http://api.example.test")  # plain http so the fake transport answers
    assert any(isinstance(handler, ingest_github.NoRedirect) for handler in scanner._opener.handlers)
    assert not any(type(handler) is urllib.request.HTTPRedirectHandler for handler in scanner._opener.handlers)
    # Swap the transport for the fake one, keep every other handler of the client's opener.
    scanner._opener = urllib.request.build_opener(ingest_github.NoRedirect(), Redirecting())
    with pytest.raises(ApiBudgetError, match="HTTP 302") as caught:
        scanner._open("http://api.example.test/probe")
    assert SECRET not in str(caught.value)
    assert served == ["http://api.example.test/probe"]  # the target host was never contacted

    # Proof the test is sensitive: urllib's default handler would have followed the redirect.
    default = urllib.request.build_opener(Redirecting())
    with pytest.raises(urllib.error.HTTPError):
        default.open("http://api.example.test/probe", timeout=1)
    assert served[-1] == "http://evil.example/steal"


def test_requests_outside_the_api_host_are_refused_before_sending(monkeypatch):
    sent = []
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", lambda *a, **k: sent.append(a))
    scanner = make_client()
    with pytest.raises(ApiBudgetError, match="another host"):
        scanner._open("https://evil.example/rate_limit")
    assert sent == []


def failing_open(monkeypatch, error, clock: list[float] | None = None, advance: float = 0.0):
    """Make every request fail before the body arrives with ``error``.

    ``clock`` is a fake monotonic clock; ``advance`` is added to it by the failing opener.
    """
    if clock is not None:
        monkeypatch.setattr(ingest_github, "monotonic", lambda: clock[0])

    def opened(request, timeout=None):
        if clock is not None:
            clock[0] += advance
        raise error

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", lambda opener, request, data=None, timeout=None: opened(request))


REACHED = "GitHub API could not be reached"
SLOW = ingest_github.SLOW_RESPONSE_MESSAGE


@pytest.mark.parametrize("error", [TimeoutError("timed out"), urllib.error.URLError(TimeoutError("timed out"))])
def test_a_wait_capped_by_the_total_limit_reports_the_limit(monkeypatch, error):
    # 5 seconds of total limit is shorter than the 15 second socket timeout, so that wait was the limit.
    failing_open(monkeypatch, error)
    scanner = make_client(timeout_sec=15.0, total_timeout_sec=5.0)
    with pytest.raises(ApiBudgetError) as caught:
        one_request(scanner)
    assert str(caught.value) == SLOW
    assert SECRET not in str(caught.value)
    assert scanner.requests_used == 1


def test_a_plain_socket_timeout_before_the_body_reports_an_unreachable_api(monkeypatch):
    clock = [0.0]
    # The socket timeout (15) is shorter than the total limit (30): the wait was capped by the socket timeout.
    failing_open(monkeypatch, TimeoutError("timed out"), clock, advance=15.0)
    with pytest.raises(ApiBudgetError) as caught:
        one_request(make_client(timeout_sec=15.0, total_timeout_sec=30.0))
    assert str(caught.value) == REACHED


def test_another_failure_during_a_capped_wait_reports_an_unreachable_api(monkeypatch):
    # The wait was capped by the limit, but a refused connection is not a timeout.
    failing_open(monkeypatch, urllib.error.URLError(ConnectionRefusedError("refused")))
    with pytest.raises(ApiBudgetError) as caught:
        one_request(make_client(timeout_sec=15.0, total_timeout_sec=5.0))
    assert str(caught.value) == REACHED


def test_any_failure_after_the_total_limit_has_passed_reports_the_limit(monkeypatch):
    clock = [0.0]
    failing_open(monkeypatch, urllib.error.URLError("connection reset"), clock, advance=31.0)
    with pytest.raises(ApiBudgetError) as caught:
        one_request(make_client(timeout_sec=15.0, total_timeout_sec=30.0))
    assert str(caught.value) == SLOW


def test_a_timeout_before_the_body_leaves_no_export(monkeypatch, tmp_path, capsys):
    """End to end through the command line: exit code 4 and the fixed line."""
    from firmsafe import cli

    # The default limit of 30 seconds has passed when the connection fails.
    failing_open(monkeypatch, urllib.error.URLError("connection reset"), [0.0], advance=31.0)
    (tmp_path / "COGNITIVE.md").write_text("x", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_API_URL", "https://api.example.test")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    code = cli.main([
        "scan", "--repo", "acme/shop", "--heuristic-critical-paths", "--days", "30",
        "--out-json", "s.json", "--out-md", "r.md", "--max-api-requests", "800",
    ])
    assert code == 4
    captured = capsys.readouterr()
    # The invalid policy file only adds its notice; the last line is the abort.
    assert captured.err.strip().splitlines()[-1] == f"[FIRMSAFE-API] {SLOW}"
    assert captured.err.count("[FIRMSAFE-API]") == 1
    assert captured.out == ""
    assert not (tmp_path / "s.json").exists() and not (tmp_path / "r.md").exists()


def test_read_failures_abort(monkeypatch):
    class Unreadable(FakeResponse):
        def read(self, size=-1):
            raise urllib.error.URLError("connection reset")

    monkeypatch.setattr(
        urllib.request.OpenerDirector, "open", lambda opener, request, data=None, timeout=None: Unreadable({}, request.full_url)
    )
    with pytest.raises(ApiBudgetError, match="could not be read"):
        one_request(make_client())


# --- Total time limit per request ---------------------------------------------

SLOW = "GitHub API response did not arrive within the total time limit"


class DrippingResponse(FakeResponse):
    """A response that arrives a few bytes at a time; every read moves the clock."""

    def __init__(self, payload, url: str, clock: list[float], seconds_per_read: float, drip: int) -> None:
        super().__init__(payload, url)
        self._clock = clock
        self._seconds = seconds_per_read
        self._drip = drip
        self.reads = 0

    def read(self, size: int = -1) -> bytes:
        self._clock[0] += self._seconds
        self.reads += 1
        if not self._body:
            return b""
        piece, self._body = self._body[: self._drip], self._body[self._drip :]
        return piece


def serve(monkeypatch, response_factory):
    """Answer every request with ``response_factory(url)``."""

    def opened(request, timeout=None):
        return response_factory(request.full_url)

    monkeypatch.setattr(
        urllib.request.OpenerDirector, "open", lambda opener, request, data=None, timeout=None: opened(request)
    )


def probe_body() -> bytes:
    return json.dumps({"resources": {"core": {"remaining": 5000}}}).encode()


def test_a_response_arriving_a_few_bytes_at_a_time_is_cut_off(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(ingest_github, "monotonic", lambda: clock[0])

    def no_sleep(seconds):
        raise AssertionError(f"time.sleep({seconds}) must never be called")

    monkeypatch.setattr("time.sleep", no_sleep)
    calls = []
    made = []

    def factory(url):
        calls.append(url)
        # Three bytes every two seconds: each read returns long before the 15 second socket timeout.
        response = DrippingResponse({}, url, clock, seconds_per_read=2.0, drip=3)
        response._body = probe_body()
        made.append(response)
        return response

    serve(monkeypatch, factory)
    scanner = make_client(timeout_sec=15.0, total_timeout_sec=30.0)
    with pytest.raises(ApiBudgetError) as caught:
        one_request(scanner)
    assert str(caught.value) == SLOW
    assert SECRET not in str(caught.value)
    # Aborted once the limit passed, and not retried: one request, none of it slept.
    assert scanner.requests_used == 1
    assert calls == ["https://api.example.test/probe"]
    # The body is 37 bytes and would take about 25 seconds; wait, that is inside the limit.
    assert made[0].reads > 1


def test_a_trickling_body_is_never_read_to_its_end(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(ingest_github, "monotonic", lambda: clock[0])
    made = []

    def factory(url):
        # One byte a second. The 37 byte body would arrive after 37 seconds.
        response = DrippingResponse({}, url, clock, seconds_per_read=1.0, drip=1)
        response._body = probe_body()
        made.append(response)
        return response

    serve(monkeypatch, factory)
    with pytest.raises(ApiBudgetError, match="total time limit"):
        one_request(make_client(total_timeout_sec=20.0))
    assert made[0].reads == 20  # the reads up to 20 seconds; the limit stopped the next one
    assert made[0]._body != b""


def test_the_total_time_limit_counts_from_the_start_of_the_request(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(ingest_github, "monotonic", lambda: clock[0])
    reads = []

    class LateHeaders(FakeResponse):
        def read(self, size=-1):
            reads.append(size)
            return super().read(size)

    def factory(url):
        clock[0] += 30.5  # the connection and the headers alone used up the limit
        return LateHeaders({}, url)

    serve(monkeypatch, factory)
    with pytest.raises(ApiBudgetError) as caught:
        one_request(make_client(total_timeout_sec=30.0))
    assert str(caught.value) == SLOW
    assert reads == []  # not one byte of the body was waited for


def test_a_slow_but_complete_response_within_the_limit_is_read_whole(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(ingest_github, "monotonic", lambda: clock[0])
    payload = {"resources": {"core": {"remaining": 5000}}, "padding": "x" * (200 * 1024)}
    sizes = []

    class Chunked(FakeResponse):
        """Every read takes a quarter second."""

        def read(self, size=-1):
            clock[0] += 0.25
            sizes.append(size)
            piece, self._body = self._body[:size], self._body[size:]
            return piece

    serve(monkeypatch, lambda url: Chunked(payload, url))
    data, _ = make_client(total_timeout_sec=30.0)._get_page("https://api.example.test/probe")
    assert data == payload
    assert sizes and max(sizes) == 64 * 1024
    assert clock[0] == 1.25  # five reads (the last one empty) of a quarter second


def test_one_socket_wait_never_outlasts_the_time_left():
    class Sock:
        def __init__(self):
            self.waits = []
            self.current = 15.0

        def gettimeout(self):
            return self.current

        def settimeout(self, seconds):
            self.waits.append(seconds)
            self.current = seconds

    response = type("Response", (), {})()
    response.fp = type("File", (), {})()
    response.fp.raw = type("Raw", (), {"_sock": Sock()})()
    shorten = ingest_github.GitHubClient._shorten_socket_wait
    shorten(response, 7.5)
    shorten(response, 1.0)
    assert response.fp.raw._sock.waits == [7.5, 1.0]  # shortened, never lengthened back
    # A response whose socket cannot be reached is left alone; the limit is still checked between chunks.
    shorten(FakeResponse({}, "https://x.test"), 1.0)
    shorten(object(), 1.0)


def test_a_real_trickling_connection_is_abandoned_at_the_limit():
    """Over a real socket: the server keeps sending, and the client stops waiting at the limit."""
    import http.client
    import threading

    body = b"x" * 400  # two bytes every hundredth of a second: about two seconds in total
    sent = []
    release = threading.Event()

    def trickle(server):
        try:
            server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body))
            for index in range(0, len(body), 2):
                if release.wait(0.01):
                    break
                server.sendall(body[index : index + 2])
                sent.append(index + 2)
        except OSError:
            pass
        finally:
            release.wait(5)
            server.close()

    client_side, server_side = socket.socketpair()
    thread = threading.Thread(target=trickle, args=(server_side,), daemon=True)
    thread.start()
    try:
        response = http.client.HTTPResponse(client_side, method="GET")
        response.begin()
        client_side.settimeout(15.0)
        started = time.monotonic()
        with pytest.raises(ApiBudgetError) as caught:
            make_client(timeout_sec=15.0, total_timeout_sec=0.2)._read_body(response, started)
        elapsed = time.monotonic() - started
        assert str(caught.value) == SLOW
        # Without the shortened wait the last read alone could block up to 15 seconds.
        assert elapsed < 1.0
        assert len(sent) < len(body) // 2
    finally:
        release.set()
        thread.join(6)
        client_side.close()
        server_side.close()


def test_a_socket_that_stops_sending_is_also_cut_off_at_the_limit():
    """Nothing more arrives: the shortened wait gives up at the limit, not after 15 seconds."""
    import http.client

    client_side, server_side = socket.socketpair()
    server_side.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nxy")
    try:
        response = http.client.HTTPResponse(client_side, method="GET")
        response.begin()
        client_side.settimeout(15.0)
        started = time.monotonic()
        with pytest.raises(ApiBudgetError) as caught:
            make_client(timeout_sec=15.0, total_timeout_sec=0.2)._read_body(response, started)
        assert str(caught.value) == SLOW
        assert time.monotonic() - started < 1.0
    finally:
        client_side.close()
        server_side.close()


NOT_A_LIMIT = [0, -1, True, "15", float("nan"), float("-nan"), float("inf"), float("-inf")]


@pytest.mark.parametrize("bad", NOT_A_LIMIT)
def test_the_total_limit_is_validated_like_the_other_settings(bad):
    # NaN passes every comparison and infinity is never reached: both would switch the limit off.
    with pytest.raises(PolicyConfigError, match="total_timeout_sec"):
        make_client(total_timeout_sec=bad)
    assert make_client(total_timeout_sec=45).total_timeout_sec == 45.0


@pytest.mark.parametrize("bad", NOT_A_LIMIT)
def test_the_socket_timeout_rejects_the_same_values(bad):
    with pytest.raises(PolicyConfigError, match="timeout_sec"):
        make_client(timeout_sec=bad)
    assert make_client(timeout_sec=4).timeout_sec == 4.0


def test_nan_and_infinity_are_rejected_before_any_request(monkeypatch):
    """Sensitivity check: the "above 0" comparison alone let these values through."""
    sent = []
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", lambda *a, **k: sent.append(a))
    for value in (math.nan, math.inf):  # negative infinity was already rejected as "not above 0"
        assert not (value <= 0)
        with pytest.raises(PolicyConfigError):
            GitHubClient(base_url="https://api.example.test", token=SECRET, timeout_sec=value)
        with pytest.raises(PolicyConfigError):
            GitHubClient(base_url="https://api.example.test", token=SECRET, total_timeout_sec=value)
    assert sent == []


def test_no_single_wait_before_the_body_is_longer_than_the_total_limit(monkeypatch):
    seen = []

    def opened(opener, request, data=None, timeout=None):
        seen.append(timeout)
        return FakeResponse({"resources": {"core": {"remaining": 5000}}}, request.full_url)

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", opened)
    # A shorter total limit caps every wait on the connection and the headers.
    one_request(make_client(timeout_sec=15.0, total_timeout_sec=5.0))
    # A longer total limit leaves the socket timeout as it was.
    one_request(make_client(timeout_sec=15.0, total_timeout_sec=30.0))
    assert seen == [5.0, 15.0]


def test_a_connection_that_fails_while_the_body_is_read_ends_the_scan(monkeypatch):
    class CutOff(FakeResponse):
        def read(self, size=-1):
            raise http.client.IncompleteRead(b'{"resources": {"core": {')

    monkeypatch.setattr(
        urllib.request.OpenerDirector, "open", lambda opener, request, data=None, timeout=None: CutOff({}, request.full_url)
    )
    with pytest.raises(ApiBudgetError) as caught:
        one_request(make_client())
    assert str(caught.value) == "GitHub API could not be read"
    assert SECRET not in str(caught.value)


# --- Token handling ----------------------------------------------------------


def test_token_is_sent_as_bearer_and_never_echoed(github):
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    scanner = make_client()
    github.fail = {"/commits": 403}
    with pytest.raises(ApiBudgetError) as caught:
        scanner.scan("acme/shop", POLICY, now=NOW)
    assert SECRET not in str(caught.value)
    assert SECRET not in repr(scanner)
    for _url, headers in github.calls:
        assert headers["Authorization"] == f"Bearer {SECRET}"


def test_no_authorization_header_without_a_token(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    seen = []

    def urlopen(request, timeout=None):
        seen.append(dict(request.headers))
        return FakeResponse({"resources": {"core": {"remaining": 5000}}}, request.full_url)

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", lambda opener, request, data=None, timeout=None: urlopen(request))
    one_request(GitHubClient(base_url="https://api.example.test", token=None))
    assert "Authorization" not in seen[0]


def test_environment_supplies_defaults(monkeypatch):
    monkeypatch.setenv("GITHUB_API_URL", "https://ghes.example.test/api/v3/")
    monkeypatch.setenv("GITHUB_TOKEN", " t0k ")
    scanner = GitHubClient()
    assert scanner.base_url == "https://ghes.example.test/api/v3"
    assert "t0k" not in repr(scanner)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_api_requests": 0},
        {"max_api_requests": True},
        {"max_api_requests": 2.5},
        {"timeout_sec": 0},
        {"timeout_sec": float("nan")},
        {"token": "abc\r\nX-Injected: 1"},
    ],
)
def test_invalid_client_settings_are_config_errors(kwargs):
    with pytest.raises(PolicyConfigError):
        make_client(**kwargs)


@pytest.mark.parametrize("base", ["ftp://api.example.test", "api.example.test", "https://x.test/a?b=1"])
def test_invalid_base_url_is_a_config_error(base):
    with pytest.raises(PolicyConfigError):
        GitHubClient(base_url=base, token=SECRET)


@pytest.mark.parametrize("repo", ["acme", "acme/shop/extra", "", "  ", "acme/../shop", "acme/..", "a b/shop"])
def test_invalid_repo_slugs_are_config_errors(repo):
    with pytest.raises(PolicyConfigError):
        split_repo_slug(repo)


def test_repo_slug_is_split():
    assert split_repo_slug(" acme/shop ") == ("acme", "shop")


# --- Diff scrubbing and pseudonymization -------------------------------------


def test_patch_and_urls_are_scrubbed_immediately(github):
    served = [api_file("services/billing/a.py")]
    github.prs = {1: api_pr(1, files=served)}
    assert MARKER in json.dumps(served) and URL_MARKER in json.dumps(served)
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    record = result.records[0]
    assert record.files == (FileStat("services/billing/a.py", 150, 150, "modified"),)
    dumped = json.dumps(dataclasses.asdict(record), default=str)
    assert MARKER not in dumped and URL_MARKER not in dumped
    assert set(dataclasses.asdict(record.files[0])) == {"filename", "additions", "deletions", "status"}


def test_scrub_happens_before_a_file_stat_is_built():
    import ast

    assert ingest_github.SCRUBBED_FILE_KEYS == ("patch", "raw_url", "blob_url", "contents_url")
    source = Path(ingest_github.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    function = next(
        node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "_fetch_files"
    )
    scrub_lines = [
        node.lineno
        for node in ast.walk(function)
        if isinstance(node, ast.For)
        and isinstance(node.iter, ast.Name)
        and node.iter.id == "SCRUBBED_FILE_KEYS"
        and any(
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "pop"
            and call.args
            and isinstance(call.args[0], ast.Name)
            and call.args[0].id == node.target.id
            for statement in node.body
            for call in ast.walk(statement)
        )
    ]
    built = min(
        node.lineno
        for node in ast.walk(function)
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "FileStat"
    )
    assert len(scrub_lines) == 1 and scrub_lines[0] < built


def test_logins_are_pseudonymized_and_bodies_dropped(github):
    github.prs = {
        1: api_pr(
            1,
            author="Alice",
            labels=("paired", "bug"),
            files=[api_file("services/billing/a.py")],
            reviews=[
                {
                    "user": {"login": "Bob", "type": "User"},
                    "state": "APPROVED",
                    "submitted_at": iso(NOW),
                    "body": "Please rename this function and add a test.",
                },
                {
                    "user": {"login": "carol", "type": "User"},
                    "state": "APPROVED",
                    "submitted_at": iso(NOW),
                    "body": "lgtm",
                },
                {"user": {"login": "carol", "type": "User"}, "state": "PENDING", "submitted_at": None},
            ],
            comments=[{"user": {"login": "dave", "type": "User"}, "created_at": iso(NOW), "body": MARKER}],
            commits=[
                {
                    "sha": "3f4b1a9c2d7e8f5a6b0c1d2e3f4a5b6c7d8e9f01",
                    "parents": [{"sha": "0" * 40}],
                    "commit": {
                        "message": "Fix billing\n\nCo-Authored-By: Dana <dana@example.com>",
                        "author": {"date": iso(NOW - timedelta(hours=3))},
                        "committer": {"date": iso(NOW - timedelta(hours=2))},
                    },
                },
                {
                    "sha": "a" * 40,
                    "parents": [{"sha": "0" * 40}, {"sha": "1" * 40}],
                    "commit": {
                        "message": "Merge branch",
                        "author": {"date": iso(NOW - timedelta(hours=1))},
                        "committer": {"date": iso(NOW - timedelta(hours=1))},
                    },
                },
            ],
        ),
        2: api_pr(2, author="alice", files=[api_file("services/billing/a.py")]),
    }
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    first, second = result.records
    dumped = json.dumps(dataclasses.asdict(result), default=str)
    for leak in ("Alice", "alice", "Bob", "carol", "dave", "dana@example.com", "3f4b1a9c2d", MARKER, "Fix billing"):
        assert leak not in dumped, leak
    assert re.fullmatch(r"[0-9a-f]{64}", first.author_token)
    assert first.author_token == second.author_token  # same login, same run
    assert first.labels == ("paired", "bug")
    assert [(r.state, r.is_substantive_body, r.is_bot) for r in first.reviews] == [
        ("APPROVED", True, False),
        ("APPROVED", False, False),
    ]
    assert len({first.author_token, first.reviews[0].reviewer_token, first.inline_comments[0].author_token}) == 3
    assert [(c.is_merge_commit, c.has_human_coauthor_trailer) for c in first.commits] == [(False, True), (True, False)]


def test_bot_authors_and_missing_accounts_are_skipped_before_files(github):
    github.prs = {
        1: api_pr(1, author="dependabot[bot]", kind="Bot"),
        2: api_pr(2, author="Renovate"),
        3: api_pr(3, author="someone"),
    }
    del github.prs[3]["user"]
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert result.records == ()
    assert result.bots_and_excluded_prs_skipped == 3
    assert result.total_merged_prs_analyzed == 0
    assert github.calls_to("/files") == []


# --- Comments in the conversation ---------------------------------------------


def test_comments_in_the_conversation_are_read_from_the_issue_endpoint(github):
    github.prs = {
        1: api_pr(
            1,
            author="Alice",
            files=[api_file("services/billing/a.py")],
            issue_comments=[
                issue_comment("Alice", when=NOW - timedelta(hours=2)),  # the author
                issue_comment("Frank", when=NOW - timedelta(hours=3)),  # another person
                issue_comment("ci-runner", kind="Bot"),  # a GitHub App bot
                issue_comment("Renovate"),  # a bot named in the policy
                {"user": None, "created_at": iso(NOW)},  # no account
                {"user": {"login": "grace"}, "created_at": None},  # no time
            ],
        ),
    }
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    record = result.records[0]
    assert github.calls_to("/repos/acme/shop/issues/1/comments") == ["/repos/acme/shop/issues/1/comments"]
    conversation = record.conversation_comments
    assert [(c.is_bot, c.author_token == record.author_token) for c in conversation] == [
        (False, True),
        (False, False),
        (True, False),
        (True, False),
    ]
    assert [c.created_at for c in conversation[:2]] == [NOW - timedelta(hours=2), NOW - timedelta(hours=3)]
    assert record.inline_comments == ()
    # The comment text is never looked at, and no login reaches a record.
    dumped = json.dumps(dataclasses.asdict(result), default=str)
    for leak in ("Alice", "Frank", "grace", "ci-runner", "Renovate", "explain the retry"):
        assert leak not in dumped, leak


def test_only_critical_path_pull_requests_get_their_conversation_read(github):
    github.prs = {
        1: api_pr(1, files=[api_file("docs/readme.md")], issue_comments=[issue_comment()]),
        2: api_pr(2, files=[api_file("services/billing/a.py")], issue_comments=[issue_comment()]),
    }
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert github.calls_to("/issues/2/comments") == ["/repos/acme/shop/issues/2/comments"]
    assert len(result.records[0].conversation_comments) == 1


def test_the_conversation_is_read_over_the_whole_contributor_window(github):
    # Outside the scan window the commits are skipped, the conversation is not.
    github.prs = {1: api_pr(1, merged=NOW - timedelta(days=120), files=[api_file("services/billing/a.py")], issue_comments=[issue_comment()])}
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert result.records[0].commits == ()
    assert len(result.records[0].conversation_comments) == 1


def test_a_conversation_request_fails_like_any_other(github):
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")], issue_comments=[issue_comment()])}
    github.fail = {"/issues/": 429}
    with pytest.raises(ApiBudgetError, match="HTTP 429"):
        make_client().scan("acme/shop", POLICY, now=NOW)


def test_every_pull_request_cost_is_counted(github):
    # files, reviews, inline comments, conversation comments and commits: five requests
    # for one pull request touching critical code paths, after the one request that lists the window.
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert result.requests_used == 6
    assert ingest_github.REQUESTS_PER_PULL_REQUEST == 5


# --- Scan loop: windows, paging, fast skip -----------------------------------


def test_fast_skip_fetches_no_reviews_comments_or_commits(github):
    github.prs = {1: api_pr(1)}
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert result.total_merged_prs_analyzed == 1
    assert result.critical_path_merged_prs == 0
    assert result.records == ()
    assert github.calls_to("/files")
    assert not any(github.calls_to(suffix) for suffix in ("/reviews", "/comments", "/commits"))


def test_prs_with_only_excluded_files_are_skipped(github):
    github.prs = {1: api_pr(1, files=[api_file("services/billing/yarn.lock")])}
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert result.bots_and_excluded_prs_skipped == 1
    assert result.total_merged_prs_analyzed == 0
    assert not any(github.calls_to(suffix) for suffix in ("/reviews", "/comments", "/commits"))


def test_unmerged_and_out_of_window_prs_are_skipped(github):
    github.prs = {
        1: unmerged(1),
        2: api_pr(2, merged=NOW - timedelta(days=181), files=[api_file("services/billing/b.py")]),
        3: api_pr(3, merged=NOW - timedelta(days=179), files=[api_file("services/billing/a.py")]),
    }
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert [r.merged_at for r in result.records] == [NOW - timedelta(days=179)]
    assert result.total_merged_prs_analyzed == 0  # only in the contributor window
    assert github.calls_to("/files") == ["/repos/acme/shop/pulls/3/files"]


def test_paging_stops_at_the_first_pr_older_than_the_contributor_window(github):
    github.page_size = 2
    github.prs = {
        1: api_pr(1, merged=NOW - timedelta(days=200), files=[api_file("services/billing/a.py")]),
        2: api_pr(2, merged=NOW - timedelta(days=10)),
        3: api_pr(3),
        4: api_pr(4, merged=NOW - timedelta(days=150)),
        5: api_pr(5, merged=NOW - timedelta(days=30)),
        6: api_pr(6, merged=NOW - timedelta(days=210)),
        7: api_pr(7, merged=NOW - timedelta(days=220)),  # sits on page 4
    }
    make_client().scan("acme/shop", POLICY, now=NOW)
    listing = [url for url in github.paths() if url == "/repos/acme/shop/pulls"]
    # page 1: [3, 2]; page 2: [5, 4]; page 3: [1 (too old), 6] stops the scan.
    # Page 3 links to page 4, which is never requested.
    assert len(listing) == 3
    assert github.calls_to("/files") == [
        "/repos/acme/shop/pulls/3/files",
        "/repos/acme/shop/pulls/2/files",
        "/repos/acme/shop/pulls/5/files",
        "/repos/acme/shop/pulls/4/files",
    ]


def test_contributor_window_prs_fetch_reviews_but_not_commits(github):
    github.prs = {1: api_pr(1, merged=NOW - timedelta(days=120), files=[api_file("services/billing/a.py")])}
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert len(result.records) == 1
    assert result.records[0].commits == ()
    assert github.calls_to("/reviews") and github.calls_to("/comments")
    assert github.calls_to("/commits") == []
    assert result.total_merged_prs_analyzed == 0
    assert result.critical_path_merged_prs == 0


def test_wider_scan_window_widens_the_contributor_window(github):
    import dataclasses

    policy = dataclasses.replace(POLICY, window_days=180)
    github.prs = {1: api_pr(1, merged=NOW - timedelta(days=150), files=[api_file("services/billing/a.py")])}
    result = make_client().scan("acme/shop", policy, now=NOW)
    assert result.metrics_cutoff == NOW - timedelta(days=180)
    assert result.privacy_cutoff == NOW - timedelta(days=180)
    assert github.calls_to("/commits") == ["/repos/acme/shop/pulls/1/commits"]


def test_repo_overview_counts(github):
    github.prs = {
        1: api_pr(1, author="a", files=[api_file("services/billing/a.py")]),
        2: api_pr(2, author="b", files=[api_file("services/billing/b.py")]),
        3: api_pr(3, author="c"),
        4: api_pr(4, author="dependabot[bot]", kind="Bot"),
        5: api_pr(5, author="d", files=[api_file("yarn.lock")]),
    }
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert result.repo_overview == {
        "total_merged_prs_analyzed": 3,
        "bots_and_excluded_prs_skipped": 2,
        "critical_path_merged_prs": 2,
        "critical_path_pr_share_pct": 66.7,
    }


def test_empty_repository(github):
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert result.records == ()
    assert result.repo_overview["critical_path_pr_share_pct"] == 0.0
    assert result.requests_used == 1  # the listing alone


def test_scan_records_feed_the_metrics(github):
    from firmsafe.metrics import compute_module_reports

    for index, author in enumerate(("a", "c", "d")):
        merged = NOW - timedelta(days=index + 1)
        github.prs[index + 1] = api_pr(
            index + 1,
            author=author,
            merged=merged,
            files=[api_file(f"services/billing/{index}.py", 150, 150)],
            reviews=[
                {
                    "user": {"login": "b", "type": "User"},
                    "state": "APPROVED",
                    "submitted_at": iso(merged - timedelta(minutes=30)),
                    "body": "Looks good to me.",
                }
            ],
        )
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    report = compute_module_reports(result.records, POLICY, result.metrics_cutoff, result.privacy_cutoff)
    assert [r.module_path for r in report] == ["services/billing"]
    assert report[0].status == "REPORTED"
    assert report[0].large_critical_path_pr_count == 3
    assert report[0].zero_comment_approval_rate == 1.0


def test_parse_github_time():
    assert parse_github_time("2026-10-05T09:00:00Z", "x") == utc("2026-10-05T09:00:00")
    assert parse_github_time("2026-10-05T11:00:00+02:00", "x") == utc("2026-10-05T09:00:00")
    assert parse_github_time(None, "x") is None
    with pytest.raises(ApiBudgetError):
        parse_github_time("yesterday", "x")


def test_ingest_module_source_never_sleeps():
    source = Path(ingest_github.__file__).read_text(encoding="utf-8")
    assert "sleep" not in source.replace("Never sleep or retry", "").replace("never be called", "")


def test_fast_skip_fetches_no_conversation_either(github):
    github.prs = {1: api_pr(1, files=[api_file("docs/readme.md")], issue_comments=[issue_comment()])}
    make_client().scan("acme/shop", POLICY, now=NOW)
    assert not any("/issues/" in path for path in github.paths())


# --- Long scans: the window is listed first and the scan warns early ----------


def window_of(count: int, **kwargs) -> dict[int, dict]:
    """``count`` merged pull requests of different people, newest first."""
    return {
        number: api_pr(number, author=f"author-{number}", merged=NOW - timedelta(hours=number), **kwargs)
        for number in range(1, count + 1)
    }


def test_the_window_is_listed_before_any_file_is_fetched(github):
    github.page_size = 2
    github.prs = window_of(5, files=[api_file("services/billing/a.py")])
    make_client().scan("acme/shop", POLICY, now=NOW)
    paths = github.paths()
    listing = [index for index, path in enumerate(paths) if path == "/repos/acme/shop/pulls"]
    first_file = paths.index("/repos/acme/shop/pulls/1/files")
    assert len(listing) == 3  # three pages of two
    assert max(listing) < first_file
    # The files are fetched in the order of the listing: newest first (pull request 1 here).
    assert [path for path in paths if path.endswith("/files")][:2] == [
        "/repos/acme/shop/pulls/1/files",
        "/repos/acme/shop/pulls/2/files",
    ]


def test_a_scan_that_may_not_fit_its_budget_is_reported_before_the_fetching(github):
    github.prs = window_of(60, files=[api_file("docs/readme.md")])
    requested_when_warned = []

    def warn(message):
        requested_when_warned.append(list(github.paths()))
        warnings.append(message)

    warnings: list[str] = []
    scanner = make_client(max_api_requests=100)
    scanner.scan("acme/shop", POLICY, now=NOW, warn=warn)
    assert requested_when_warned == [[ "/repos/acme/shop/pulls" ] * 1]
    assert warnings == [
        "This scan may not finish within its limits. 60 merged pull requests in the window need "
        "between 60 and 300 API requests. Only 99 requests are left in the request budget of 100. "
        "The scan stops with exit code 4 at the first limit reached. Raise --max-api-requests, or "
        "shorten the window with --days to need fewer requests."
    ]


def test_a_scan_that_cannot_fit_its_budget_is_said_so_and_still_runs(github):
    github.prs = window_of(60, files=[api_file("docs/readme.md")])
    warnings: list[str] = []
    scanner = make_client(max_api_requests=50)
    with pytest.raises(ApiBudgetError, match="budget of 50 requests is exhausted"):
        scanner.scan("acme/shop", POLICY, now=NOW, warn=warnings.append)
    assert warnings == [
        "This scan cannot finish within its limits. 60 merged pull requests in the window need "
        "at least 60 API requests. Only 49 requests are left in the request budget of 50. The scan "
        "stops with exit code 4 at the first limit reached. Raise --max-api-requests, or shorten "
        "the window with --days to need fewer requests."
    ]
    assert scanner.requests_used == 50


def test_a_scan_that_may_not_fit_the_quota_is_reported_with_the_numbers_of_the_headers(github):
    github.prs = window_of(60, files=[api_file("docs/readme.md")])
    github.set_quota(200)
    reset = datetime.fromtimestamp(int(FakeGitHub.FULL_QUOTA["x-ratelimit-reset"]), timezone.utc)
    warnings: list[str] = []
    result = make_client(max_api_requests=2000).scan("acme/shop", POLICY, now=NOW, warn=warnings.append)
    assert len(result.records) == 0 and len(warnings) == 1
    assert warnings == [
        "This scan may not finish within its limits. 60 merged pull requests in the window need "
        "between 60 and 300 API requests. GitHub has only 200 of 5000 requests per hour left for "
        f"these endpoints (counting starts again at {reset:%H:%M} UTC). The scan stops with exit code 4 "
        "at the first limit reached. Run the scan again when more of the hour's quota is left, or "
        "shorten the window with --days."
    ]


def test_a_scan_too_long_for_a_full_hour_is_told_to_shorten_the_window(github):
    github.prs = window_of(1100, files=[api_file("docs/readme.md")])
    warnings: list[str] = []
    make_client(max_api_requests=20000).scan("acme/shop", POLICY, now=NOW, warn=warnings.append)
    assert len(warnings) == 1
    assert "need between 1100 and 5500 API requests" in warnings[0]
    assert "Raise --max-api-requests" not in warnings[0]
    assert warnings[0].endswith("Shorten the window with --days to need fewer requests.")


@pytest.mark.parametrize(
    "count, budget, remaining",
    [
        (10, 800, 5000),  # 10 to 50 requests: fits every limit
        (100, 800, 5000),  # at most 500: fits
        (150, 800, 750),  # at most 750: fits both what is left
        (0, 5, 5),  # nothing left to fetch
    ],
)
def test_a_scan_that_fits_its_limits_is_not_reported(github, count, budget, remaining):
    github.prs = window_of(count, files=[api_file("docs/readme.md")])
    github.set_quota(remaining)
    warnings: list[str] = []
    make_client(max_api_requests=budget).scan("acme/shop", POLICY, now=NOW, warn=warnings.append)
    assert warnings == []


def test_a_warning_that_cannot_be_shown_does_not_stop_the_scan(github):
    github.prs = window_of(60, files=[api_file("docs/readme.md")])

    def broken(message):
        raise OSError("standard error is closed")

    shown: list[str] = []
    scanner = make_client(max_api_requests=100)  # too small for at most 300 requests: a warning is due
    result = scanner.scan("acme/shop", POLICY, now=NOW, warn=broken)
    assert result.total_merged_prs_analyzed == 60
    assert ingest_github.long_scan_warning(60, 1, 100, scanner.rate_limit) is not None


def test_headers_without_a_lookup_leave_the_quota_numbers_as_they_were(github):
    github.prs = {1: api_pr(1, files=[api_file("services/billing/a.py")])}
    scanner = make_client()
    before = ingest_github.RateLimit(5000, 4999, 1)
    scanner.rate_limit = before
    scanner._read_rate_limit(object())  # no get method at all
    assert scanner.rate_limit is before
    scanner._read_rate_limit({"x-ratelimit-limit": 5000})  # plain integers, not text
    assert scanner.rate_limit is before


def test_only_a_status_word_is_kept_for_a_file(github):
    github.prs = {1: api_pr(1, files=[{"filename": "services/billing/a.py", "additions": 1, "deletions": 0, "status": {"patch": "x"}}, api_file("services/billing/b.py", status="removed")])}
    record = make_client().scan("acme/shop", POLICY, now=NOW).records[0]
    assert [f.status for f in record.files] == ["modified", "removed"]


def test_without_a_recipient_a_long_scan_still_runs(github):
    github.prs = window_of(60, files=[api_file("docs/readme.md")])
    result = make_client(max_api_requests=100).scan("acme/shop", POLICY, now=NOW)
    assert result.total_merged_prs_analyzed == 60


def test_bots_and_unmerged_pull_requests_do_not_make_a_scan_long(github):
    github.prs = {
        **window_of(3, files=[api_file("docs/readme.md")]),
        4: api_pr(4, author="dependabot[bot]", kind="Bot"),
        5: unmerged(5),
        6: api_pr(6, merged=NOW - timedelta(days=181)),
    }
    warnings: list[str] = []
    make_client(max_api_requests=16).scan("acme/shop", POLICY, now=NOW, warn=warnings.append)
    assert warnings == []  # 3 to 15 requests fit the 15 that are left after the listing


def test_long_scan_warning_counts_only_what_is_still_to_be_fetched():
    full = FakeGitHub.FULL_QUOTA
    quota = ingest_github.RateLimit(5000, 4990, int(full["x-ratelimit-reset"]))
    # 3000 were listed and 1990 of the budget are left: 1990 to 9950 requests.
    warning = ingest_github.long_scan_warning(1990, 10, 2000, quota)
    assert "1990 merged pull requests in the window need between 1990 and 9950 API requests" in warning
    assert "Only 1990 requests are left in the request budget of 2000" in warning
    assert ingest_github.long_scan_warning(100, 10, 2000, quota) is None


def test_the_warning_never_repeats_a_header_value():
    quota = ingest_github.RateLimit(5000, 100, 10 ** 15)  # no date can hold this
    warning = ingest_github.long_scan_warning(2000, 10, 9000, quota)
    assert "counting starts again" not in warning
    assert "1000000000000000" not in warning


# --- No-setup discovery: declared, structural and keyword bases ---------------

DISCOVERY_PATHS = ("/repos/acme/shop", "/rules/branches/", "/git/trees/", "/contents/")

OWNER_LOGIN = "alice-the-owner"
OWNER_TEAM = "billing-team"


def discovery_paths(github: FakeGitHub) -> list[str]:
    return [
        path
        for path in github.paths()
        if path == "/repos/acme/shop" or any(part in path for part in DISCOVERY_PATHS[1:])
    ]


def basis_by_path(result) -> dict[str, str]:
    from firmsafe.metrics import compute_module_reports

    return {
        report.module_path: report.basis
        for report in compute_module_reports(result.records, result.policy, result.metrics_cutoff, result.privacy_cutoff)
    }


def tree_of(*paths: str, truncated: bool = False) -> dict:
    return {
        "sha": "0" * 40,
        "truncated": truncated,
        "tree": [{"path": path, "type": "blob", "sha": "1" * 40, "mode": "100644"} for path in paths],
    }


def one_file_pr(number: int, author: str, filename: str, loc: int = 300) -> dict:
    return api_pr(number, author=author, files=[api_file(filename, loc // 2, loc - loc // 2)])


def three_authors(filename: str, prefix: str = "services/billing") -> list[dict]:
    return [one_file_pr(index + 1, author, filename) for index, author in enumerate(("a", "c", "d"))]


# Enough unrelated files for a narrow declared path to stay under one fifth of the tree.
FILLER = tuple(f"apps/web/file{index}.py" for index in range(40))


def test_codeowners_paths_become_modules_declared_by_the_project(github):
    github.repository = {"default_branch": "main", "owner": {"login": OWNER_LOGIN}}
    github.tree = tree_of("src/payments/charge.py", "docs/CODEOWNERS", *FILLER)
    github.contents["docs/CODEOWNERS"] = codeowners_document(
        f"# owners\nsrc/payments/ @pay-team {OWNER_LOGIN}\n/apps/ledger/ @platform\n* @{OWNER_TEAM}\n"
    )
    for index, pr in enumerate(three_authors("src/payments/charge.py")):
        github.prs[index + 1] = pr

    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)

    assert basis_by_path(result) == {"src/payments": "CODEOWNERS"}
    rules = [(rule.raw_pattern, rule.basis) for rule in result.policy.critical_path_rules]
    assert rules[:2] == [("src/payments/**", "CODEOWNERS"), ("apps/ledger/**", "CODEOWNERS")]
    assert all(basis == "KEYWORD" for _, basis in rules[2:])
    # Owners name people. They are used for nothing and kept nowhere.
    dumped = json.dumps(dataclasses.asdict(result), default=str)
    for owner in (OWNER_LOGIN, OWNER_TEAM, "pay-team", "@platform", "alice"):
        assert owner not in dumped
    # Only the CODEOWNERS file the tree shows is requested.
    assert [p for p in github.paths() if "/contents/" in p] == ["/repos/acme/shop/contents/docs/CODEOWNERS"]
    assert result.requests_used == len(github.calls)


def test_all_three_codeowners_locations_are_merged_when_the_tree_lists_them(github):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of("CODEOWNERS", "docs/CODEOWNERS", ".github/CODEOWNERS", "src/payments/charge.py", *FILLER)
    github.contents["CODEOWNERS"] = codeowners_document("src/payments/ @team-a\n")
    github.contents["docs/CODEOWNERS"] = codeowners_document("apps/ledger/ @team-b\n")
    github.contents[".github/CODEOWNERS"] = codeowners_document("apps/billing/ @team-c\n")
    for index, pr in enumerate(three_authors("src/payments/charge.py")):
        github.prs[index + 1] = pr
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    assert sorted(path.split("/contents/")[1] for path in github.paths() if "/contents/" in path) == [
        ".github/CODEOWNERS",
        "CODEOWNERS",
        "docs/CODEOWNERS",
    ]
    declared = [rule.raw_pattern for rule in result.policy.critical_path_rules if rule.basis == "CODEOWNERS"]
    assert sorted(declared) == ["apps/billing/**", "apps/ledger/**", "src/payments/**"]
    assert basis_by_path(result) == {"src/payments": "CODEOWNERS"}


@pytest.mark.parametrize("tree", [None, {"truncated": True, "tree": []}])
def test_without_a_complete_tree_nothing_declared_or_structural_is_used(github, tree):
    github.repository = {"default_branch": "main"}
    github.tree = tree
    github.contents["CODEOWNERS"] = codeowners_document("src/** @team\n")
    github.prs[1] = one_file_pr(1, "a", "services/billing/charge.py")
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    assert basis_by_path(result) == {"services/billing": "KEYWORD"}
    # Nothing declared is measured without a tree, so CODEOWNERS is not even read.
    assert not any("/contents/" in path for path in github.paths())


def test_declared_paths_win_over_keywords_for_the_same_files(github):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of(".github/CODEOWNERS", "src/auth/jwt.py", *FILLER)
    github.contents[".github/CODEOWNERS"] = codeowners_document("src/** @team\n")
    for index, pr in enumerate(three_authors("src/auth/jwt.py")):
        github.prs[index + 1] = pr
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    # The keyword rule would have made "src/auth"; the project declared "src".
    assert basis_by_path(result) == {"src": "CODEOWNERS"}


def test_broad_declared_paths_are_ownership_defaults_and_are_dropped(github):
    github.repository = {"default_branch": "main"}
    # 90 of 100 files sit under packages/, like a monorepo ownership default.
    github.tree = tree_of(
        "CODEOWNERS", *(f"packages/pkg{i % 9}/mod{i}/file{i}.py" for i in range(90)), *(f"apps/web/f{i}.py" for i in range(10))
    )
    github.contents["CODEOWNERS"] = codeowners_document(
        "packages/** @team\nwww/ @docs\napps/api/v2/ @api-team\nDockerfile @devops\n"
    )
    github.prs[1] = one_file_pr(1, "a", "packages/pkg0/mod0/auth/login.py")
    github.prs[2] = one_file_pr(2, "c", "apps/web/f0.py")
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    declared = [rule.raw_pattern for rule in result.policy.critical_path_rules if rule.basis == "CODEOWNERS"]
    # packages/ covers 90%; www/ is a declaration for a folder with no files... it covers none.
    assert sorted(declared) == ["Dockerfile", "apps/api/v2/**", "www/**"]
    assert "packages/**" not in declared
    assert basis_by_path(result) == {"packages/pkg0/mod0/auth": "KEYWORD"}
    assert result.critical_path_merged_prs == 1


def test_default_owner_pattern_names_no_critical_path(github):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of("CODEOWNERS", "docs/readme.md", *FILLER)
    github.contents["CODEOWNERS"] = codeowners_document("* @everyone\n")
    github.prs[1] = one_file_pr(1, "a", "docs/readme.md")
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    assert result.critical_path_merged_prs == 0
    assert not any(rule.basis == "CODEOWNERS" for rule in result.policy.critical_path_rules)


def test_branch_rule_paths_count_like_codeowners(github):
    github.repository = {"default_branch": "release/v2"}
    github.tree = tree_of(".github/workflows/ci.yml", "lib/engine.py", *FILLER)
    github.branch_rules = [
        {"type": "pull_request", "ruleset_id": 1},
        {
            "type": "file_path_restriction",
            "ruleset_id": 7,
            "parameters": {"restricted_file_paths": [".github/workflows/*", "lib/", "*"], "ignored_file_paths": []},
        },
        {"type": "file_path_restriction", "parameters": {"restricted_file_paths": "not-a-list"}},
    ]
    github.prs[1] = one_file_pr(1, "a", ".github/workflows/deploy.yml")
    github.prs[2] = one_file_pr(2, "c", "lib/engine.py")

    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)

    assert basis_by_path(result) == {
        ".github/workflows": "BRANCH_RULE",
        "lib": "BRANCH_RULE",
    }
    # The branch name is sent as one encoded path segment.
    assert "/repos/acme/shop/rules/branches/release%2Fv2" in github.paths()


def test_broad_branch_rule_paths_are_dropped_too(github):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of(*(f"packages/pkg{i}/file{i}.py" for i in range(90)), *(f"apps/web/f{i}.py" for i in range(10)))
    github.branch_rules = [
        {"type": "file_path_restriction", "parameters": {"restricted_file_paths": ["packages/", "apps/web/f0.py"]}}
    ]
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    declared = [rule.raw_pattern for rule in result.policy.critical_path_rules if rule.basis == "BRANCH_RULE"]
    assert declared == ["apps/web/f0.py"]


def test_file_tree_yields_workflow_kubernetes_and_migration_folders_plus_single_files(github):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of(
        ".github/workflows/ci.yml",
        "Dockerfile",
        "apps/api/v2/Dockerfile",
        "apps/api/v2/auth/login.py",
        "apps/api/v2/other.py",
        "deploy/docker-compose.yaml",
        "infra/prod/main.tf",
        "infra/prod/variables.tf.json",
        "k8s/deployment.yaml",
        "charts/shop/Chart.yaml",
        "db/migrate/0001_create_users.sql",
        "db/migrate/0002_add_ledger.rb",
        "services/auth/jwt.py",
        "services/billing/charge.py",
    )
    files = [
        ".github/workflows/deploy.yml",
        "Dockerfile",
        "apps/api/v2/Dockerfile",
        "apps/api/v2/auth/login.py",
        "apps/api/v2/other.py",
        "deploy/docker-compose.yaml",
        "infra/prod/main.tf",
        "k8s/service.yaml",
        "charts/shop/values.yaml",
        "db/migrate/0003_add_index.py",
        "services/auth/jwt.py",
        "services/billing/charge.py",
    ]
    for index, filename in enumerate(files):
        github.prs[index + 1] = one_file_pr(index + 1, f"user{index}", filename)

    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)

    assert basis_by_path(result) == {
        ".github/workflows": "FILE_TREE",
        "_root": "FILE_TREE",
        "apps/api/v2": "FILE_TREE",  # the Dockerfile alone; its folder is not a critical code path as a whole
        "apps/api/v2/auth": "KEYWORD",  # the login code stays visible as its own module
        "deploy": "FILE_TREE",
        "infra/prod": "FILE_TREE",
        "k8s": "FILE_TREE",
        "charts/shop": "FILE_TREE",
        "db/migrate": "FILE_TREE",
        "services/auth": "KEYWORD",
        "services/billing": "KEYWORD",
    }
    assert result.critical_path_merged_prs == 11  # apps/api/v2/other.py is an ordinary file
    assert len(result.records[-2].files) == 1


def test_repository_without_codeowners_or_branch_rules_scans_by_keyword(github):
    github.repository = {"default_branch": "main"}
    for index, pr in enumerate(three_authors("services/billing/charge.py")):
        github.prs[index + 1] = pr

    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)

    assert basis_by_path(result) == {"services/billing": "KEYWORD"}
    assert result.total_merged_prs_analyzed == 3
    assert result.requests_used == len(github.calls)
    assert discovery_paths(github) == [
        "/repos/acme/shop",
        "/repos/acme/shop/rules/branches/main",
        "/repos/acme/shop/git/trees/main",
    ]


def test_complete_tree_without_codeowners_skips_the_contents_requests(github):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of("README.md", "services/billing/charge.py")
    github.prs[1] = one_file_pr(1, "a", "services/billing/charge.py")
    make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    assert not any("/contents/" in path for path in github.paths())
    assert any(url.endswith("/git/trees/main?recursive=1") for url, _ in github.calls)


def test_one_overlong_tree_path_makes_the_whole_tree_unavailable(github):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of("Dockerfile", "ok.tf", "CODEOWNERS", "x" * 1025)
    github.contents["CODEOWNERS"] = codeowners_document("Dockerfile @team\n")
    github.prs[1] = one_file_pr(1, "a", "Dockerfile")
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    assert basis_by_path(result) == {}
    assert result.critical_path_merged_prs == 0


def test_overlong_path_on_a_folder_entry_makes_the_tree_unavailable(github):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of("Dockerfile")
    github.tree["tree"].append({"path": "x" * 1025, "type": "tree"})
    github.prs[1] = one_file_pr(1, "a", "Dockerfile")
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    assert basis_by_path(result) == {}


def test_discovery_requests_count_against_the_budget(github):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of("CODEOWNERS", "Dockerfile")
    github.contents["CODEOWNERS"] = codeowners_document("Dockerfile @team\n")
    scanner = make_client(max_api_requests=4)
    # 1 repository, 2 branch rules, 3 tree, 4 CODEOWNERS; the pull request list is request 5.
    with pytest.raises(ApiBudgetError, match="budget of 4 requests is exhausted"):
        scanner.scan("acme/shop", heuristic_policy(), now=NOW)
    assert scanner.requests_used == 4
    assert len(github.calls) == 4
    assert not any(path == "/repos/acme/shop/pulls" for path in github.paths())

    # With one request more the window is listed; the first file request is then refused.
    scanner = make_client(max_api_requests=5)
    github.prs[1] = one_file_pr(1, "a", "Dockerfile")
    with pytest.raises(ApiBudgetError, match="budget of 5 requests is exhausted"):
        scanner.scan("acme/shop", heuristic_policy(), now=NOW)
    assert [path for path in github.paths() if "pulls" in path] == ["/repos/acme/shop/pulls"]


def test_every_discovery_request_is_counted(github):
    github.repository = {"default_branch": "main"}
    github.prs[1] = one_file_pr(1, "a", "services/billing/charge.py")
    scanner = make_client()
    scanner.scan("acme/shop", heuristic_policy(), now=NOW)
    # preflight, repository, 404 branch rules, 404 tree, then listing, files,
    # reviews, comments and commits for the one pull request touching critical code paths.
    assert scanner.requests_used == len(github.calls) == 9


@pytest.mark.parametrize("needle, code", [("/git/trees/", 500), ("/rules/branches/", 403), ("/contents/", 429)])
def test_discovery_aborts_on_any_error_other_than_404(github, needle, code):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of("CODEOWNERS")
    github.contents["CODEOWNERS"] = codeowners_document("Dockerfile @team\n")
    github.fail = {needle: code}
    with pytest.raises(ApiBudgetError, match=f"HTTP {code}"):
        make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    assert len([path for path in github.paths() if needle in path]) == 1


def test_missing_repository_still_aborts_on_the_pull_request_list(github):
    github.fail = {"/repos/acme/shop/pulls": 404}
    with pytest.raises(ApiBudgetError, match="HTTP 404"):
        make_client().scan("acme/shop", heuristic_policy(), now=NOW)


def test_explicit_policy_makes_no_discovery_requests(github):
    github.repository = {"default_branch": "main"}
    github.prs[1] = one_file_pr(1, "a", "services/billing/charge.py")
    result = make_client().scan("acme/shop", POLICY, now=NOW)
    assert discovery_paths(github) == []
    assert result.policy is POLICY
    assert basis_by_path(result) == {"services/billing": "COGNITIVE_MD"}


def test_unreadable_codeowners_documents_are_ignored(github):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS", "src/x.py", *FILLER)
    github.contents["CODEOWNERS"] = {"type": "file", "encoding": "none", "content": "src/** @team"}
    github.contents[".github/CODEOWNERS"] = {"type": "file", "encoding": "base64", "size": 10 ** 6, "content": ""}
    github.contents["docs/CODEOWNERS"] = codeowners_document("src/** @team")
    github.prs[1] = one_file_pr(1, "a", "src/x.py")
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    assert basis_by_path(result) == {"src": "CODEOWNERS"}


def test_oversized_or_binary_codeowners_is_ignored(github):
    github.repository = {"default_branch": "main"}
    github.tree = tree_of("CODEOWNERS", "src/x.py", *FILLER)
    github.contents["CODEOWNERS"] = {"type": "file", "encoding": "base64", "size": 10, "content": "not base64!"}
    github.prs[1] = one_file_pr(1, "a", "src/x.py")
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    assert result.critical_path_merged_prs == 0


@pytest.mark.parametrize("branch", ["../../rate_limit", "a b", "x\r\nInjected: 1", "", "é", None, 7])
def test_unusable_branch_names_never_reach_a_url(github, branch):
    github.repository = {"default_branch": branch}
    github.contents["CODEOWNERS"] = codeowners_document("services/billing/charge.py @team\n")
    github.prs[1] = one_file_pr(1, "a", "services/billing/charge.py")
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    paths = github.paths()
    assert not any("/rules/branches/" in path or "/git/trees/" in path or "/contents/" in path for path in paths)
    assert all("%" not in url and " " not in url for url, _ in github.calls)
    assert basis_by_path(result) == {"services/billing": "KEYWORD"}


def test_lie_about_codeowners_size_is_not_trusted(github):
    github.repository = {"default_branch": "main"}
    big = "src/** @team\n" * 30000  # 390,000 bytes, far over the 256 KiB limit
    github.tree = tree_of("CODEOWNERS", "src/x.py", *FILLER)
    github.contents["CODEOWNERS"] = {
        "type": "file",
        "encoding": "base64",
        "size": 10,
        "content": base64.b64encode(big.encode()).decode(),
    }
    github.prs[1] = one_file_pr(1, "a", "src/x.py")
    result = make_client().scan("acme/shop", heuristic_policy(), now=NOW)
    assert result.critical_path_merged_prs == 0
    valid = base64.b64encode(b"src/** @team").decode()
    assert ingest_github._codeowners_text({"type": "file", "encoding": "base64", "size": -1, "content": valid}) == ""
    assert ingest_github._codeowners_text({"type": "file", "encoding": "base64", "size": 0, "content": valid}) == "src/** @team"
