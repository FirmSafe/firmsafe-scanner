"""GitLab REST v4 client and VCS provider (GitLab.com and self-managed).

Standard library ``urllib`` only. Requests go only to the configured
``GITLAB_API_URL`` origin (default ``https://gitlab.com/api/v4``), redirects
are refused before the token can be forwarded, and the token
(``GITLAB_TOKEN`` or ``CI_JOB_TOKEN``) is never printed, logged, stored or
exported. Diffs are removed as soon as a ``changes`` response is parsed unless
the safe lane is explicitly enabled. Logins and commit SHAs are pseudonymized
in volatile memory.
"""

from __future__ import annotations

import base64
import http.client
import json
import math
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from time import monotonic
from typing import Any, Callable, Iterator

from firmsafe.ingest_github import (
    CODEOWNERS_LOCATIONS,
    MAX_CODEOWNERS_BYTES,
    MAX_RESPONSE_BYTES,
    PER_PAGE,
    PREFLIGHT_MIN_REMAINING,
    READ_CHUNK_BYTES,
    NoRedirect,
    ScanResult,
    _is_plain_ref,
    build_opener,
)
from firmsafe.metrics import has_human_coauthor_trailer
from firmsafe.models import (
    ApiBudgetError,
    CognitivePolicy,
    CommentEvent,
    CommitEvent,
    FileStat,
    PolicyConfigError,
    PullRequestRecord,
    ReviewEvent,
)
from firmsafe.policy import (
    MAX_TREE_ENTRIES,
    MAX_TREE_PATH_CHARS,
    codeowners_patterns,
    discovered_policy,
    group_files_by_module,
    is_excluded,
)
from firmsafe.privacy import EphemeralPseudonymizer, is_bot_account
from firmsafe.vcs.base import ChangedFile, NormalizedPR
from firmsafe.vcs.checkpoint import (
    CheckpointState,
    PendingPR,
    delete_checkpoint,
    load_checkpoint,
    policy_fingerprint,
    repo_fingerprint,
    save_checkpoint,
)

DEFAULT_GITLAB_BASE_URL = "https://gitlab.com/api/v4"
DEFAULT_MAX_API_REQUESTS = 800
DEFAULT_TIMEOUT_SEC = 15.0
DEFAULT_TOTAL_TIMEOUT_SEC = 30.0
USER_AGENT = "firmsafe/0.2.0"
SLOW_RESPONSE_MESSAGE = "GitLab API response did not arrive within the total time limit"
# Requests one merge request can need for full detail: changes, approvals,
# discussions and versions. Used only for the long-scan warning.
REQUESTS_PER_MERGE_REQUEST = 4
_MAX_NUMBER_RE = re.compile(r"[0-9]{1,15}")
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_NEXT_LINK_RE = re.compile(r'<([^<>"]+)>\s*;\s*rel="next"')
_PROJECT_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
_SCRUBBED_CHANGE_KEYS = ("diff", "raw", "raw_url", "blob_url", "contents_url")


@dataclass(frozen=True, slots=True)
class RateLimit:
    """What the GitLab rate-limit headers of the latest response reported."""

    remaining: int
    reset: int | None = None
    limit: int | None = None


def parse_gitlab_time(value: object, what: str) -> datetime | None:
    """Parse an ISO 8601 GitLab timestamp into an aware UTC datetime."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ApiBudgetError(f"GitLab API returned an unreadable {what} timestamp")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ApiBudgetError(f"GitLab API returned an unreadable {what} timestamp") from None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_gitlab_project(repo: str) -> str:
    """Validate a GitLab project path (``group/project``) or numeric id."""
    if not isinstance(repo, str):
        raise PolicyConfigError("--repo must be a GitLab project path or id")
    text = repo.strip()
    if (
        not text
        or len(text) > 300
        or not _PROJECT_RE.fullmatch(text)
        or any(part in (".", "..") for part in text.split("/"))
    ):
        raise PolicyConfigError("--repo must be a GitLab project path or id")
    return text


def _header_value(headers: Any, name: str) -> str | None:
    if headers is None:
        return None
    lower = name.lower()
    for candidate in (name, lower):
        try:
            value = headers.get(candidate)
        except AttributeError:
            return None
        if isinstance(value, str):
            return value
    try:
        items = headers.items()
    except AttributeError:
        return None
    for key, value in items:
        if isinstance(key, str) and key.lower() == lower and isinstance(value, str):
            return value
    return None


def _number_text(headers: Any, name: str) -> int | None:
    raw = _header_value(headers, name)
    if raw is None:
        return None
    text = raw.strip()
    if not _MAX_NUMBER_RE.fullmatch(text):
        return None
    return int(text)


def _reset_time(reset: int | None) -> str:
    if reset is None:
        return ""
    try:
        return datetime.fromtimestamp(reset, timezone.utc).strftime("%H:%M UTC")
    except (OverflowError, OSError, ValueError):
        return ""


def long_scan_warning(
    merge_requests: int,
    requests_used: int,
    max_api_requests: int,
    rate_limit: RateLimit | None,
) -> str | None:
    """The warning for a GitLab scan that may not fit its limits, or None."""
    if merge_requests <= 0:
        return None
    least = merge_requests
    most = merge_requests * REQUESTS_PER_MERGE_REQUEST
    budget_left = max_api_requests - requests_used
    budget_blocks = most > budget_left
    quota = rate_limit
    quota_blocks = quota is not None and most > quota.remaining
    if not (budget_blocks or quota_blocks):
        return None
    certain = least > budget_left or (quota is not None and least > quota.remaining)
    lead = (
        "This scan cannot finish within its limits."
        if certain
        else "This scan may not finish within its limits."
    )
    count = (
        f"{merge_requests} merged merge request{'s' if merge_requests != 1 else ''} in the window "
        f"{'need' if merge_requests != 1 else 'needs'}"
    )
    if certain:
        size = f"{count} at least {least} API requests."
    else:
        size = f"{count} between {least} and {most} API requests."
    limits = []
    if budget_blocks:
        left = f"{budget_left} request{'s' if budget_left != 1 else ''} {'are' if budget_left != 1 else 'is'}"
        limits.append(f"Only {left} left in the request budget of {max_api_requests}")
    if quota_blocks:
        hour = _reset_time(quota.reset)
        when = f" (counting starts again at {hour})" if hour else ""
        limits.append(
            f"GitLab has only {quota.remaining} requests per minute left for these endpoints{when}"
        )
    outcome = "The scan stops with exit code 4 at the first limit reached."
    if budget_blocks:
        advice = "Raise --max-api-requests, or shorten the window with --days to need fewer requests."
    elif quota.limit is not None and most <= quota.limit:
        advice = "Run the scan again when more of the rate limit is left, or shorten the window with --days."
    else:
        advice = "Shorten the window with --days to need fewer requests."
    return f"{lead} {size} {' and '.join(limits)}. {outcome} {advice}"


class GitLabClient:
    """Read/write GitLab REST v4 client with a hard request budget."""

    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        max_api_requests: int = DEFAULT_MAX_API_REQUESTS,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        total_timeout_sec: float = DEFAULT_TOTAL_TIMEOUT_SEC,
    ) -> None:
        base = base_url if base_url is not None else os.environ.get("GITLAB_API_URL")
        base = (base or DEFAULT_GITLAB_BASE_URL).strip().rstrip("/")
        parsed = urllib.parse.urlsplit(base)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or any(char.isspace() or ord(char) < 32 for char in base)
        ):
            raise PolicyConfigError("GITLAB_API_URL must be an http(s) base URL")
        if parsed.query or parsed.fragment:
            raise PolicyConfigError("GITLAB_API_URL must be a base URL without a query")
        if parsed.username is not None or parsed.password is not None:
            raise PolicyConfigError("GITLAB_API_URL must be a base URL without a user name or password")

        auth_name = "PRIVATE-TOKEN"
        if token is not None:
            secret = token
        else:
            env_token = os.environ.get("GITLAB_TOKEN")
            if env_token:
                secret = env_token
            else:
                job_token = os.environ.get("CI_JOB_TOKEN")
                if job_token:
                    secret = job_token
                    auth_name = "JOB-TOKEN"
                else:
                    secret = ""
        secret = secret.strip() if isinstance(secret, str) else ""
        if secret and (len(secret) > 512 or not all(33 <= ord(char) < 127 for char in secret)):
            raise PolicyConfigError("the GitLab token contains invalid characters")

        if isinstance(max_api_requests, bool) or not isinstance(max_api_requests, int):
            raise PolicyConfigError("max_api_requests must be a positive integer")
        if max_api_requests < 1:
            raise PolicyConfigError("max_api_requests must be a positive integer")
        if (
            isinstance(timeout_sec, bool)
            or not isinstance(timeout_sec, (int, float))
            or not math.isfinite(timeout_sec)
            or timeout_sec <= 0
        ):
            raise PolicyConfigError("timeout_sec must be above 0")
        if (
            isinstance(total_timeout_sec, bool)
            or not isinstance(total_timeout_sec, (int, float))
            or not math.isfinite(total_timeout_sec)
            or total_timeout_sec <= 0
        ):
            raise PolicyConfigError("total_timeout_sec must be above 0")

        self.base_url = base
        self._origin = (parsed.scheme, parsed.netloc)
        self._token: str | None = secret or None
        self._auth_name = auth_name
        self.max_api_requests = max_api_requests
        self.timeout_sec = float(timeout_sec)
        self.total_timeout_sec = float(total_timeout_sec)
        self.requests_used: int = 0
        self.rate_limit: RateLimit | None = None
        self._opener = build_opener()

    def __repr__(self) -> str:
        return f"GitLabClient(base_url={self.base_url!r}, requests_used={self.requests_used})"

    # --- Request layer ------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if self._token:
            headers[self._auth_name] = self._token
        return headers

    def _check_budget(self) -> None:
        if self.requests_used >= self.max_api_requests:
            raise ApiBudgetError(f"API request budget of {self.max_api_requests} requests is exhausted")

    def _check_url(self, url: str) -> None:
        target = urllib.parse.urlsplit(url)
        if (target.scheme, target.netloc) != self._origin or target.username or target.password:
            raise ApiBudgetError("GitLab API request pointed at another host")

    def _wait_ran_out(self, error: BaseException, started: float) -> bool:
        if monotonic() - started >= self.total_timeout_sec:
            return True
        if self.total_timeout_sec > self.timeout_sec:
            return False
        reason = getattr(error, "reason", None)
        return isinstance(error, TimeoutError) or isinstance(reason, TimeoutError)

    def _seconds_left(self, started: float) -> float:
        return self.total_timeout_sec - (monotonic() - started)

    @staticmethod
    def _shorten_socket_wait(response: Any, seconds: float) -> None:
        try:
            sock = response.fp.raw._sock
            current = sock.gettimeout()
            sock.settimeout(seconds if current is None else min(seconds, current))
        except (AttributeError, OSError, TypeError, ValueError):
            pass

    def _read_body(self, response: Any, started: float) -> bytes:
        read_one = getattr(response, "read1", None) or response.read
        chunks: list[bytes] = []
        allowed = MAX_RESPONSE_BYTES + 1
        while True:
            left = self._seconds_left(started)
            if left <= 0:
                raise ApiBudgetError(SLOW_RESPONSE_MESSAGE)
            self._shorten_socket_wait(response, left)
            try:
                chunk = read_one(min(READ_CHUNK_BYTES, allowed))
            except TimeoutError:
                raise ApiBudgetError(SLOW_RESPONSE_MESSAGE) from None
            left = self._seconds_left(started)
            if left <= 0:
                raise ApiBudgetError(SLOW_RESPONSE_MESSAGE)
            if not chunk:
                break
            chunks.append(chunk)
            allowed -= len(chunk)
            if allowed <= 0:
                break
        return b"".join(chunks)

    def _next_link(self, current_url: str, headers: Any) -> str | None:
        link = _header_value(headers, "Link") or ""
        next_url: str | None = None
        if link:
            found = _NEXT_LINK_RE.search(link)
            if found:
                next_url = found.group(1)
                if any(not 33 <= ord(char) < 127 for char in next_url):
                    raise ApiBudgetError("GitLab API pagination returned an unusable link")
                target = urllib.parse.urlsplit(next_url)
                if (target.scheme, target.netloc) != self._origin:
                    raise ApiBudgetError("GitLab API pagination pointed at another host")
        if next_url is None:
            next_page = _header_value(headers, "X-Next-Page")
            if next_page is not None:
                text = next_page.strip()
                if text and text != "0":
                    if not text.isdigit() or len(text) > 9:
                        raise ApiBudgetError("GitLab API pagination returned an unusable link")
                    parts = urllib.parse.urlsplit(current_url)
                    query = dict(urllib.parse.parse_qsl(parts.query))
                    query["page"] = text
                    next_url = urllib.parse.urlunsplit(
                        parts._replace(query=urllib.parse.urlencode(query))
                    )
        return next_url

    def _read_rate_limit(self, headers: Any) -> None:
        remaining = _number_text(headers, "RateLimit-Remaining")
        if remaining is None:
            remaining = _number_text(headers, "X-RateLimit-Remaining")
        if remaining is None:
            return
        reset = _number_text(headers, "RateLimit-Reset")
        if reset is None:
            reset = _number_text(headers, "X-RateLimit-Reset")
        limit = _number_text(headers, "RateLimit-Limit")
        if limit is None:
            limit = _number_text(headers, "X-RateLimit-Limit")
        self.rate_limit = RateLimit(remaining=remaining, reset=reset, limit=limit)

    def _request(
        self,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
        allow_not_found: bool = False,
    ) -> tuple[Any, str | None]:
        if method not in ("GET", "POST", "PUT", "PATCH"):
            raise PolicyConfigError("unsupported GitLab request method")
        self._check_budget()
        self._check_url(url)
        self.requests_used += 1
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = self._headers()
        if body is not None:
            headers["Content-Type"] = "application/json"
        started = monotonic()
        try:
            request = urllib.request.Request(url, data=body, headers=headers, method=method)
            response = self._opener.open(request, timeout=min(self.timeout_sec, self.total_timeout_sec))
        except urllib.error.HTTPError as error:
            if allow_not_found and method == "GET" and error.code == 404:
                error.close()
                return None, None
            error.close()
            raise ApiBudgetError(f"GitLab API returned HTTP {error.code}") from None
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as error:
            if self._wait_ran_out(error, started):
                raise ApiBudgetError(SLOW_RESPONSE_MESSAGE) from None
            raise ApiBudgetError("GitLab API could not be reached") from None
        geturl = getattr(response, "geturl", None)
        if callable(geturl):
            landed = urllib.parse.urlsplit(str(geturl()))
            if (landed.scheme, landed.netloc) != self._origin:
                response.close()
                raise ApiBudgetError("GitLab API redirected the request to another host")
        raw = b""
        response_headers: Any = None
        next_url: str | None = None
        retry_after = False
        try:
            try:
                raw = self._read_body(response, started)
                response_headers = getattr(response, "headers", None)
                next_url = self._next_link(url, response_headers)
                self._read_rate_limit(response_headers)
                retry_value = _header_value(response_headers, "Retry-After")
                retry_after = bool(retry_value and retry_value.strip())
            except ApiBudgetError:
                raise
            except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException):
                raise ApiBudgetError("GitLab API could not be read") from None
        finally:
            try:
                response.close()
            except Exception:
                pass
        if retry_after:
            raise ApiBudgetError("GitLab API asked the scan to slow down")
        self.check_rate_limit()
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ApiBudgetError("GitLab API response was too large to read")
        if not raw:
            return None, next_url
        if method == "GET":
            try:
                return json.loads(raw.decode("utf-8")), next_url
            except (UnicodeDecodeError, ValueError):
                raise ApiBudgetError("GitLab API returned unreadable JSON") from None
        if not raw.strip():
            return None, next_url
        try:
            return json.loads(raw.decode("utf-8")), next_url
        except (UnicodeDecodeError, ValueError):
            return None, next_url

    def _get_page(self, url: str, allow_not_found: bool = False) -> tuple[Any, str | None]:
        return self._request("GET", url, allow_not_found=allow_not_found)

    def _get_optional(self, url: str) -> Any:
        data, _ = self._get_page(url, allow_not_found=True)
        return data

    def _pages(self, first_url: str) -> Iterator[list[Any]]:
        url: str | None = first_url
        while url:
            page, url = self._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitLab API returned an unexpected response shape")
            yield page

    def _send_json(self, method: str, path: str, payload: dict[str, Any]) -> Any:
        data, _ = self._request(method, f"{self.base_url}{path}", payload)
        return data

    def check_rate_limit(self) -> None:
        """Abort when the latest GitLab rate-limit headers leave too little."""
        quota = self.rate_limit
        if quota is None:
            return
        min_required = min(PREFLIGHT_MIN_REMAINING, self.max_api_requests)
        if quota.remaining < min_required:
            raise ApiBudgetError(
                f"Insufficient GitLab API quota remaining ({quota.remaining} < {min_required})."
            )

    # --- Convenience used by tests and the CLI -----------------------------

    def scan(
        self,
        repo: str,
        policy: CognitivePolicy,
        now: datetime | None = None,
        warn: Callable[[str], None] | None = None,
        *,
        include_patches: bool = False,
        checkpoint_file: str | os.PathLike[str] | None = None,
    ) -> ScanResult:
        return GitLabProvider(
            repo,
            client=self,
            pseudonymizer=EphemeralPseudonymizer(),
            policy=policy,
        ).scan(
            policy,
            now=now,
            warn=warn,
            include_patches=include_patches,
            checkpoint_file=checkpoint_file,
        )


@dataclass(frozen=True, slots=True)
class _ListedMR:
    number: int
    created_at: datetime
    merged_at: datetime
    author_token: str
    labels: tuple[str, ...]
    in_metrics_window: bool


@dataclass
class _ListingProgress:
    window: list[_ListedMR]
    skipped: int
    page: int


@dataclass(frozen=True, slots=True)
class _MRFacts:
    number: int
    created_at: datetime
    merged_at: datetime | None
    updated_at: datetime | None
    author_token: str
    is_bot: bool
    labels: tuple[str, ...]
    files: tuple[ChangedFile, ...]
    reviews: tuple[ReviewEvent, ...]
    inline_comments: tuple[CommentEvent, ...]
    conversation_comments: tuple[CommentEvent, ...]
    commits: tuple[CommitEvent, ...]
    first_review: datetime | None
    first_approval: datetime | None
    last_push: datetime
    commits_after_first_review: int


class GitLabProvider:
    """GitLab REST v4 provider that satisfies :class:`VCSProvider`."""

    def __init__(
        self,
        repo: str,
        *,
        client: GitLabClient | None = None,
        pseudonymizer: EphemeralPseudonymizer | None = None,
        policy: CognitivePolicy | None = None,
        **client_kwargs: Any,
    ) -> None:
        self.repo = normalize_gitlab_project(repo)
        self.client = client if client is not None else GitLabClient(**client_kwargs)
        self._pseudonymizer = pseudonymizer if pseudonymizer is not None else EphemeralPseudonymizer()
        self._bots = policy.exclusions.bot_authors if policy is not None else ()
        self._policy = policy
        self._encoded_project = urllib.parse.quote(self.repo, safe="")

    @property
    def project_path(self) -> str:
        return self.repo

    def _project_url(self, suffix: str = "") -> str:
        return f"{self.client.base_url}/projects/{self._encoded_project}{suffix}"

    def _project_path_api(self, suffix: str = "") -> str:
        return f"/projects/{self._encoded_project}{suffix}"

    # --- Repository metadata and discovery ---------------------------------

    def detect_repo_metadata(self) -> dict:
        project = self.client._get_optional(self._project_url())
        branch = None
        if isinstance(project, dict):
            candidate = project.get("default_branch")
            if isinstance(candidate, str) and _is_plain_ref(candidate):
                branch = candidate
        return {"provider": "gitlab", "default_branch": branch}

    def _decode_file_document(self, document: Any) -> str:
        if not isinstance(document, dict):
            return ""
        if document.get("encoding") != "base64" or not isinstance(document.get("content"), str):
            return ""
        size = document.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_CODEOWNERS_BYTES:
            return ""
        content = "".join(document["content"].split())
        if len(content) > 4 * (MAX_CODEOWNERS_BYTES // 3 + 1):
            return ""
        try:
            raw = base64.b64decode(content, validate=True)
        except ValueError:
            return ""
        if len(raw) > MAX_CODEOWNERS_BYTES:
            return ""
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return ""

    def get_codeowners_and_tree(self) -> tuple[list[str], list[str]]:
        metadata = self.detect_repo_metadata()
        branch = metadata.get("default_branch")
        if not isinstance(branch, str) or not branch:
            return [], []
        quoted_branch = urllib.parse.quote(branch, safe="")
        paths: list[str] = []
        url: str | None = (
            f"{self._project_url('/repository/tree')}"
            f"?ref={quoted_branch}&recursive=true&per_page={PER_PAGE}"
        )
        entries_seen = 0
        while url:
            page, url = self.client._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitLab API returned an unexpected response shape")
            for entry in page:
                if not isinstance(entry, dict):
                    continue
                entries_seen += 1
                if entries_seen > MAX_TREE_ENTRIES:
                    return [], []
                path = entry.get("path")
                if isinstance(path, str) and len(path) > MAX_TREE_PATH_CHARS:
                    return [], []
                if entry.get("type") == "blob" and isinstance(path, str):
                    paths.append(path)
        if not paths:
            return [], []
        patterns: list[str] = []
        seen: set[str] = set()
        for location in CODEOWNERS_LOCATIONS:
            if location not in paths:
                continue
            encoded = urllib.parse.quote(location, safe="")
            document = self.client._get_optional(
                self._project_url(f"/repository/files/{encoded}?ref={quoted_branch}")
            )
            text = self._decode_file_document(document)
            if not text:
                continue
            for pattern in codeowners_patterns(text):
                if pattern not in seen:
                    seen.add(pattern)
                    patterns.append(pattern)
        return patterns, paths

    def _discover(self, policy: CognitivePolicy) -> CognitivePolicy:
        if policy.policy_mode != "heuristic":
            return policy
        metadata = self.detect_repo_metadata()
        branch = metadata.get("default_branch")
        if not isinstance(branch, str) or not branch:
            return discovered_policy(policy, (), None, (), tree_complete=False)
        quoted_branch = urllib.parse.quote(branch, safe="")
        paths: list[str] = []
        entries_seen = 0
        url: str | None = (
            f"{self._project_url('/repository/tree')}"
            f"?ref={quoted_branch}&recursive=true&per_page={PER_PAGE}"
        )
        while url:
            page, url = self.client._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitLab API returned an unexpected response shape")
            for entry in page:
                if not isinstance(entry, dict):
                    continue
                entries_seen += 1
                if entries_seen > MAX_TREE_ENTRIES:
                    return discovered_policy(policy, (), None, (), tree_complete=False)
                path = entry.get("path")
                if isinstance(path, str) and len(path) > MAX_TREE_PATH_CHARS:
                    return discovered_policy(policy, (), None, (), tree_complete=False)
                if entry.get("type") == "blob" and isinstance(path, str):
                    paths.append(path)
        texts: list[str] = []
        for location in CODEOWNERS_LOCATIONS:
            if location not in paths:
                continue
            encoded = urllib.parse.quote(location, safe="")
            document = self.client._get_optional(
                self._project_url(f"/repository/files/{encoded}?ref={quoted_branch}")
            )
            text = self._decode_file_document(document)
            if text:
                texts.append(text)
        return discovered_policy(policy, texts, None, tuple(paths), tree_complete=True)

    # --- MR parsing helpers -------------------------------------------------

    @staticmethod
    def _pr_number(value: Any, what: str = "merge request") -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ApiBudgetError(f"GitLab API returned an unreadable {what} number")
        return value

    @staticmethod
    def _user_from_record(user: Any) -> tuple[str, str] | None:
        if not isinstance(user, dict):
            return None
        username = user.get("username")
        if not isinstance(username, str) or not username:
            return None
        kind = "Bot" if user.get("bot") is True else ""
        return username, kind

    def _labels(self, item: dict[str, Any]) -> tuple[str, ...]:
        labels = item.get("labels")
        if not isinstance(labels, list):
            return ()
        result: list[str] = []
        for label in labels:
            if isinstance(label, str):
                result.append(label)
            elif isinstance(label, dict) and isinstance(label.get("name"), str):
                result.append(label["name"])
        return tuple(result)

    def _count_diff_lines(self, diff: Any) -> tuple[int, int]:
        if not isinstance(diff, str):
            return 0, 0
        additions = 0
        deletions = 0
        for line in diff.splitlines():
            if line.startswith("+++ ") or line.startswith("--- "):
                continue
            if line.startswith("+"):
                additions += 1
            elif line.startswith("-"):
                deletions += 1
        return additions, deletions

    def _changed_files(self, number: int, include_patches: bool) -> tuple[tuple[ChangedFile, ...], dict[str, Any]]:
        data, _ = self.client._get_page(
            self._project_url(f"/merge_requests/{number}/changes")
        )
        if not isinstance(data, dict):
            raise ApiBudgetError("GitLab API returned an unexpected response shape")
        changes = data.get("changes")
        if not isinstance(changes, list):
            raise ApiBudgetError("GitLab API returned an unreadable file list")
        diff_refs = data.get("diff_refs")
        refs = diff_refs if isinstance(diff_refs, dict) else {}
        files: list[ChangedFile] = []
        for item in changes:
            if not isinstance(item, dict):
                raise ApiBudgetError("GitLab API returned an unreadable file")
            # Immediate scrub: remove the diff and any content URLs first.
            raw_diff = item.pop("diff", None)
            for key in _SCRUBBED_CHANGE_KEYS:
                if key != "diff":
                    item.pop(key, None)
            patch = raw_diff if include_patches and isinstance(raw_diff, str) else None
            path = item.get("new_path") or item.get("old_path")
            if not isinstance(path, str) or not path:
                continue
            if item.get("new_file") is True:
                status = "added"
            elif item.get("deleted_file") is True:
                status = "removed"
            elif item.get("renamed_file") is True:
                status = "renamed"
            else:
                status = "modified"
            additions, deletions = self._count_diff_lines(raw_diff)
            files.append(
                ChangedFile(
                    path=path,
                    status=status,
                    additions=additions,
                    deletions=deletions,
                    patch=patch,
                )
            )
        return tuple(files), refs

    def _reviews_from_approvals(
        self,
        number: int,
        approvals: Any,
        fallback_time: datetime | None,
    ) -> list[ReviewEvent]:
        reviews: list[ReviewEvent] = []
        if not isinstance(approvals, dict):
            return reviews
        approved_by = approvals.get("approved_by")
        if not isinstance(approved_by, list):
            return reviews
        default_time = parse_gitlab_time(approvals.get("approved_at"), "approval")
        for entry in approved_by:
            user_record: Any = entry
            entry_time_raw = None
            if isinstance(entry, dict):
                user_record = entry.get("user", entry)
                entry_time_raw = entry.get("approved_at") or entry.get("created_at")
            if isinstance(entry, str):
                login = entry
                user_type = ""
            else:
                parsed = self._user_from_record(user_record)
                if parsed is None:
                    continue
                login, user_type = parsed
            submitted = parse_gitlab_time(entry_time_raw, "approval") or default_time or fallback_time
            if submitted is None:
                continue
            reviews.append(
                ReviewEvent(
                    reviewer_token=self._pseudonymizer.token(login),
                    state="APPROVED",
                    submitted_at=submitted,
                    is_substantive_body=False,
                    is_bot=is_bot_account(login, user_type, self._bots),
                )
            )
        return reviews

    def _comments_from_discussions(
        self, discussions: Any
    ) -> tuple[list[CommentEvent], list[CommentEvent]]:
        inline: list[CommentEvent] = []
        conversation: list[CommentEvent] = []
        if not isinstance(discussions, list):
            return inline, conversation
        for thread in discussions:
            if not isinstance(thread, dict):
                continue
            notes = thread.get("notes")
            if not isinstance(notes, list):
                continue
            for note in notes:
                if not isinstance(note, dict):
                    continue
                if note.get("system") is True:
                    continue
                parsed = self._user_from_record(note.get("author"))
                created_at = parse_gitlab_time(note.get("created_at"), "note")
                if parsed is None or created_at is None:
                    continue
                login, user_type = parsed
                event = CommentEvent(
                    author_token=self._pseudonymizer.token(login),
                    created_at=created_at,
                    is_bot=is_bot_account(login, user_type, self._bots),
                )
                position = note.get("position")
                if note.get("type") == "DiffNote" or (
                    isinstance(position, dict)
                    and (
                        position.get("new_path")
                        or position.get("old_path")
                        or position.get("new_line")
                        or position.get("old_line")
                    )
                ):
                    inline.append(event)
                else:
                    conversation.append(event)
        return inline, conversation

    def _commits_and_versions(
        self, versions: Any, first_review: datetime | None
    ) -> tuple[list[CommitEvent], list[datetime], int]:
        commits: list[CommitEvent] = []
        version_times: list[datetime] = []
        commit_times: list[datetime] = []
        if not isinstance(versions, list):
            return commits, version_times, 0
        for version in versions:
            if not isinstance(version, dict):
                continue
            version_time = parse_gitlab_time(version.get("created_at"), "version")
            if version_time is not None:
                version_times.append(version_time)
            version_commits = version.get("commits")
            if isinstance(version_commits, list) and version_commits:
                for commit in version_commits:
                    if not isinstance(commit, dict):
                        continue
                    committed_at = parse_gitlab_time(
                        commit.get("committed_date") or commit.get("created_at"),
                        "commit",
                    )
                    authored_at = parse_gitlab_time(
                        commit.get("authored_date") or commit.get("created_at"),
                        "commit",
                    ) or committed_at
                    if authored_at is None or committed_at is None:
                        continue
                    parents = commit.get("parent_ids")
                    message = commit.get("message")
                    commits.append(
                        CommitEvent(
                            authored_at=authored_at,
                            committed_at=committed_at,
                            is_merge_commit=isinstance(parents, list) and len(parents) > 1,
                            has_human_coauthor_trailer=has_human_coauthor_trailer(
                                message if isinstance(message, str) else ""
                            ),
                        )
                    )
                    commit_times.append(committed_at)
            elif version_time is not None:
                commits.append(
                    CommitEvent(
                        authored_at=version_time,
                        committed_at=version_time,
                        is_merge_commit=False,
                        has_human_coauthor_trailer=False,
                    )
                )
                commit_times.append(version_time)
        if first_review is not None:
            if any(
                c.is_merge_commit is False
                and c.authored_at > first_review
                for c in commits
            ):
                after = sum(
                    1
                    for c in commits
                    if not c.is_merge_commit and c.authored_at > first_review
                )
            else:
                after = sum(1 for t in version_times if t > first_review)
        else:
            after = 0
        return commits, version_times, after

    def _fetch_facts(
        self,
        number: int,
        item: dict[str, Any],
        include_patches: bool,
        preloaded_changes: tuple[tuple[ChangedFile, ...], dict[str, Any]] | None = None,
    ) -> _MRFacts:
        created_at = parse_gitlab_time(item.get("created_at"), "merge request creation")
        merged_at = parse_gitlab_time(item.get("merged_at"), "merge")
        updated_at = parse_gitlab_time(item.get("updated_at"), "merge request update")
        author = self._user_from_record(item.get("author"))
        login = author[0] if author is not None else ""
        user_type = author[1] if author is not None else ""
        is_bot = bool(author is not None and is_bot_account(login, user_type, self._bots))
        created = created_at or merged_at or updated_at or datetime.fromtimestamp(0, timezone.utc)
        fallback = merged_at or updated_at or created

        if preloaded_changes is not None:
            files, _refs = preloaded_changes
        else:
            files, _refs = self._changed_files(number, include_patches)

        approvals, _ = self.client._get_page(
            self._project_url(f"/merge_requests/{number}/approvals")
        )
        discussions, _ = self.client._get_page(
            self._project_url(f"/merge_requests/{number}/discussions")
        )
        versions, _ = self.client._get_page(
            self._project_url(f"/merge_requests/{number}/versions")
        )
        reviews = self._reviews_from_approvals(number, approvals, fallback)
        inline_comments, conversation_comments = self._comments_from_discussions(discussions)

        human_reviews = [review for review in reviews if not review.is_bot]
        review_times = [review.submitted_at for review in human_reviews]
        first_review = min(review_times) if review_times else None
        approval_times = [
            review.submitted_at for review in human_reviews if review.state == "APPROVED"
        ]
        first_approval = min(approval_times) if approval_times else None
        commits, version_times, commits_after = self._commits_and_versions(versions, first_review)
        push_times = [commit.committed_at for commit in commits] or version_times
        last_push = max(push_times) if push_times else fallback

        return _MRFacts(
            number=number,
            created_at=created,
            merged_at=merged_at,
            updated_at=updated_at,
            author_token=self._pseudonymizer.token(login) if login else self._pseudonymizer.token(""),
            is_bot=is_bot,
            labels=self._labels(item),
            files=files,
            reviews=tuple(reviews),
            inline_comments=tuple(inline_comments),
            conversation_comments=tuple(conversation_comments),
            commits=tuple(commits),
            first_review=first_review,
            first_approval=first_approval,
            last_push=last_push,
            commits_after_first_review=commits_after,
        )

    def _normalized(self, facts: _MRFacts) -> NormalizedPR:
        return NormalizedPR(
            internal_ref_id=self._pseudonymizer.token(f"mr:{facts.number}"),
            raw_number=facts.number,
            author_hmac=facts.author_token,
            is_bot=facts.is_bot,
            merged_at_utc=_iso(facts.merged_at) if facts.merged_at is not None else None,
            last_push_at_utc=_iso(facts.last_push),
            first_review_at_utc=_iso(facts.first_review) if facts.first_review is not None else None,
            first_approval_at_utc=(
                _iso(facts.first_approval) if facts.first_approval is not None else None
            ),
            comment_count=len(facts.inline_comments) + len(facts.conversation_comments),
            commits_after_first_review=facts.commits_after_first_review,
            changed_files=facts.files,
        )

    def _record(self, facts: _MRFacts) -> PullRequestRecord:
        merged_at = facts.merged_at or facts.created_at
        return PullRequestRecord(
            created_at=facts.created_at,
            merged_at=merged_at,
            author_token=facts.author_token,
            is_bot_author=facts.is_bot,
            labels=facts.labels,
            files=tuple(
                FileStat(
                    filename=item.path,
                    additions=item.additions,
                    deletions=item.deletions,
                    status=item.status,
                )
                for item in facts.files
            ),
            reviews=facts.reviews,
            inline_comments=facts.inline_comments,
            commits=facts.commits,
            conversation_comments=facts.conversation_comments,
        )

    # --- Protocol reads -----------------------------------------------------

    def _list_window(
        self,
        privacy_cutoff: datetime,
        metrics_cutoff: datetime,
        bots: tuple[str, ...],
        *,
        start_page: int = 1,
        initial_window: tuple[_ListedMR, ...] = (),
        initial_skipped: int = 0,
        progress: _ListingProgress | None = None,
    ) -> tuple[tuple[_ListedMR, ...], int]:
        window: list[_ListedMR] = list(initial_window)
        skipped = initial_skipped
        url: str | None = (
            self._project_url("/merge_requests")
            + f"?state=merged&order_by=updated_at&sort=desc&per_page={PER_PAGE}"
        )
        if start_page > 1:
            url = f"{url}&page={start_page}"
        page_number = start_page
        if progress is not None:
            progress.window = window
            progress.skipped = skipped
            progress.page = page_number
        while url:
            page, url = self.client._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitLab API returned an unexpected response shape")
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError("GitLab API returned an unreadable merge request")
                updated_at = parse_gitlab_time(item.get("updated_at"), "merge request update")
                if updated_at is None or updated_at < privacy_cutoff:
                    return tuple(window), skipped
                merged_at = parse_gitlab_time(item.get("merged_at"), "merge")
                if merged_at is None or merged_at < privacy_cutoff:
                    continue
                in_metrics_window = merged_at >= metrics_cutoff
                author = self._user_from_record(item.get("author"))
                if author is None or is_bot_account(author[0], author[1], bots):
                    if in_metrics_window:
                        skipped += 1
                    continue
                created_at = (
                    parse_gitlab_time(item.get("created_at"), "merge request creation")
                    or merged_at
                )
                window.append(
                    _ListedMR(
                        number=self._pr_number(item.get("iid")),
                        created_at=created_at,
                        merged_at=merged_at,
                        author_token=self._pseudonymizer.token(author[0]),
                        labels=self._labels(item),
                        in_metrics_window=in_metrics_window,
                    )
                )
            page_number += 1
            if progress is not None:
                progress.window = window
                progress.skipped = skipped
                progress.page = page_number
            self.client.check_rate_limit()
        return tuple(window), skipped

    def iter_merged_prs(
        self, since_utc: str, until_utc: str, include_patches: bool
    ) -> Iterator[NormalizedPR]:
        try:
            since = parse_gitlab_time(since_utc, "window start")
            until = parse_gitlab_time(until_utc, "window end")
        except ApiBudgetError:
            raise PolicyConfigError("scan window times must be ISO 8601 timestamps") from None
        if since is None or until is None:
            raise PolicyConfigError("a scan window needs a start and an end time")
        url: str | None = (
            self._project_url("/merge_requests")
            + f"?state=merged&order_by=updated_at&sort=desc&per_page={PER_PAGE}"
        )
        while url:
            page, url = self.client._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitLab API returned an unexpected response shape")
            self.client.check_rate_limit()
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError("GitLab API returned an unreadable merge request")
                updated_at = parse_gitlab_time(item.get("updated_at"), "merge request update")
                if updated_at is None or updated_at < since:
                    return
                merged_at = parse_gitlab_time(item.get("merged_at"), "merge")
                if merged_at is None or merged_at < since or merged_at > until:
                    continue
                number = self._pr_number(item.get("iid"))
                facts = self._fetch_facts(number, item, include_patches)
                yield self._normalized(facts)

    def get_single_pr(self, pr_number: int, include_patches: bool) -> NormalizedPR:
        if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
            raise PolicyConfigError("merge request number must be a positive integer")
        item, _ = self.client._get_page(
            self._project_url(f"/merge_requests/{pr_number}")
        )
        if not isinstance(item, dict):
            raise ApiBudgetError("GitLab API returned an unreadable merge request")
        facts = self._fetch_facts(pr_number, item, include_patches)
        return self._normalized(facts)

    # --- Scan (same export shape as the GitHub scan) -----------------------

    def scan(
        self,
        policy: CognitivePolicy,
        now: datetime | None = None,
        warn: Callable[[str], None] | None = None,
        *,
        include_patches: bool = False,
        checkpoint_file: str | os.PathLike[str] | None = None,
    ) -> ScanResult:
        bots = policy.exclusions.bot_authors
        exclusions = policy.exclusions.generated_and_lockfiles
        self._bots = bots
        self._policy = policy
        requested_fingerprint = policy_fingerprint(policy)

        saved: CheckpointState | None = None
        if checkpoint_file is not None:
            saved = load_checkpoint(checkpoint_file, policy)
            if saved is not None:
                if saved.provider != "gitlab":
                    raise PolicyConfigError("checkpoint file is invalid")
                if saved.repo_fingerprint != repo_fingerprint(self.repo):
                    raise PolicyConfigError("checkpoint does not match this repository")
                if saved.requested_policy_fingerprint != requested_fingerprint:
                    raise PolicyConfigError("checkpoint does not match this scan policy")

        if saved is None:
            moment = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
            metrics_cutoff = moment - timedelta(days=policy.window_days)
            contributor_days = max(policy.privacy.contributor_window_days, policy.window_days)
            privacy_cutoff = moment - timedelta(days=contributor_days)
            pseudonymizer = self._pseudonymizer
            records: list[PullRequestRecord] = []
            analyzed = 0
            critical_path_prs = 0
            window: list[_ListedMR] = []
            skipped = 0
            listing_page = 1
            phase = "discover"
        else:
            moment = saved.scanned_at
            metrics_cutoff = saved.metrics_cutoff
            privacy_cutoff = saved.privacy_cutoff
            pseudonymizer = EphemeralPseudonymizer(key=saved.key)
            self._pseudonymizer = pseudonymizer
            records = list(saved.records)
            analyzed = saved.analyzed
            critical_path_prs = sum(1 for record in records if record.merged_at >= metrics_cutoff)
            skipped = saved.skipped
            listing_page = saved.listing_page
            phase = saved.phase
            window = [
                _ListedMR(
                    number=item.number,
                    created_at=item.created_at,
                    merged_at=item.merged_at,
                    author_token=item.author_token,
                    labels=item.labels,
                    in_metrics_window=item.in_metrics_window,
                )
                for item in saved.pending
            ]
            policy = saved.effective_policy
            bots = policy.exclusions.bot_authors
            self._bots = bots

        compare_previous = bool(
            policy.oversight is not None
            and policy.oversight.enabled
            and policy.oversight.compare_previous_window
        )
        previous_cutoff = metrics_cutoff - timedelta(days=policy.window_days)
        listing_cutoff = min(privacy_cutoff, previous_cutoff) if compare_previous else privacy_cutoff

        def save_progress(
            state_phase: str,
            *,
            pending_window: list[_ListedMR],
            page_number: int = 1,
        ) -> None:
            if checkpoint_file is None:
                return
            state = CheckpointState(
                repo_fingerprint=repo_fingerprint(self.repo),
                requested_policy_fingerprint=requested_fingerprint,
                effective_policy=policy,
                scanned_at=moment,
                metrics_cutoff=metrics_cutoff,
                privacy_cutoff=privacy_cutoff,
                phase=state_phase,
                listing_page=page_number,
                pending=tuple(
                    PendingPR(
                        number=item.number,
                        created_at=item.created_at,
                        merged_at=item.merged_at,
                        author_token=item.author_token,
                        labels=item.labels,
                        in_metrics_window=item.in_metrics_window,
                    )
                    for item in pending_window
                ),
                records=tuple(records),
                analyzed=analyzed,
                critical_path_prs=critical_path_prs,
                skipped=skipped,
                key=pseudonymizer.checkpoint_key(),
                provider="gitlab",
            )
            try:
                save_checkpoint(checkpoint_file, state)
            except OSError:
                if warn is not None:
                    try:
                        warn("The checkpoint file could not be written.")
                    except Exception:
                        pass

        if phase == "discover":
            try:
                policy = self._discover(policy)
            except ApiBudgetError:
                save_progress("discover", pending_window=[], page_number=1)
                raise
            phase = "listing"
            listing_page = 1

        if phase == "listing":
            progress = _ListingProgress(
                window=list(window),
                skipped=skipped,
                page=listing_page,
            )
            try:
                window, skipped = self._list_window(
                    listing_cutoff,
                    metrics_cutoff,
                    bots,
                    start_page=listing_page,
                    initial_window=tuple(window),
                    initial_skipped=skipped,
                    progress=progress,
                )
            except ApiBudgetError:
                skipped = progress.skipped
                save_progress(
                    "listing",
                    pending_window=progress.window,
                    page_number=progress.page,
                )
                raise
            window = list(window)
            phase = "fetching"

        if saved is None or saved.phase != "fetching":
            warning = long_scan_warning(
                len(window), self.client.requests_used, self.client.max_api_requests, self.client.rate_limit
            )
            if warning is not None and warn is not None:
                try:
                    warn(warning)
                except Exception:
                    pass

        for index, item in enumerate(window):
            try:
                changed, _refs = self._changed_files(item.number, include_patches)
                kept = tuple(
                    change for change in changed if not is_excluded(change.path, exclusions)
                )
                if not kept:
                    if item.in_metrics_window:
                        skipped += 1
                    continue
                files_for_group = tuple(
                    FileStat(
                        filename=change.path,
                        additions=change.additions,
                        deletions=change.deletions,
                        status=change.status,
                    )
                    for change in kept
                )
                modules = group_files_by_module(files_for_group, policy)
                if not modules:
                    if item.in_metrics_window:
                        analyzed += 1
                    continue
                facts = self._fetch_facts(
                    item.number,
                    {
                        "created_at": _iso(item.created_at),
                        "merged_at": _iso(item.merged_at),
                        "updated_at": _iso(item.merged_at),
                        "author": {},
                        "labels": list(item.labels),
                    },
                    include_patches,
                    preloaded_changes=(kept, {}),
                )
                # Preserve the MR author token already pseudonymized at listing.
                facts = _MRFacts(
                    number=facts.number,
                    created_at=item.created_at,
                    merged_at=item.merged_at,
                    updated_at=item.merged_at,
                    author_token=item.author_token,
                    is_bot=False,
                    labels=item.labels,
                    files=facts.files,
                    reviews=facts.reviews,
                    inline_comments=facts.inline_comments,
                    conversation_comments=facts.conversation_comments,
                    commits=facts.commits,
                    first_review=facts.first_review,
                    first_approval=facts.first_approval,
                    last_push=facts.last_push,
                    commits_after_first_review=facts.commits_after_first_review,
                )
                records.append(self._record(facts))
                if item.in_metrics_window:
                    analyzed += 1
                    critical_path_prs += 1
            except ApiBudgetError:
                if checkpoint_file is not None:
                    save_progress(
                        "fetching",
                        pending_window=window[index:],
                        page_number=1,
                    )
                raise

        if checkpoint_file is not None:
            delete_checkpoint(checkpoint_file)
        return ScanResult(
            records=tuple(records),
            total_merged_prs_analyzed=analyzed,
            bots_and_excluded_prs_skipped=skipped,
            critical_path_merged_prs=critical_path_prs,
            scanned_at=moment,
            metrics_cutoff=metrics_cutoff,
            privacy_cutoff=privacy_cutoff,
            requests_used=self.client.requests_used,
            policy=policy,
        )

    # --- Writes -------------------------------------------------------------

    @staticmethod
    def _check_pr_number(pr_number: int) -> None:
        if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
            raise PolicyConfigError("merge request number must be a positive integer")

    def _find_note(self, number: int, marker: str) -> int | None:
        url: str | None = self._project_url(
            f"/merge_requests/{number}/notes?per_page={PER_PAGE}"
        )
        while url:
            page, url = self.client._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitLab API returned an unexpected response shape")
            for item in page:
                if not isinstance(item, dict):
                    continue
                body = item.get("body")
                note_id = item.get("id")
                if (
                    isinstance(body, str)
                    and marker in body
                    and isinstance(note_id, int)
                    and not isinstance(note_id, bool)
                ):
                    return note_id
        return None

    def _find_inline_note(self, number: int, marker: str) -> tuple[str, int] | None:
        """Find a marker comment among diff notes in merge request discussions."""
        url: str | None = self._project_url(
            f"/merge_requests/{number}/discussions?per_page={PER_PAGE}"
        )
        while url:
            page, url = self.client._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitLab API returned an unexpected response shape")
            for thread in page:
                if not isinstance(thread, dict):
                    continue
                discussion_id = thread.get("id")
                notes = thread.get("notes")
                if not isinstance(discussion_id, str) or not discussion_id:
                    continue
                if not isinstance(notes, list):
                    continue
                for note in notes:
                    if not isinstance(note, dict):
                        continue
                    body = note.get("body")
                    note_id = note.get("id")
                    if (
                        isinstance(body, str)
                        and marker in body
                        and isinstance(note_id, int)
                        and not isinstance(note_id, bool)
                    ):
                        return discussion_id, note_id
        return None

    def upsert_summary_comment(self, pr_number: int, marker: str, body_md: str) -> None:
        self._check_pr_number(pr_number)
        if not isinstance(marker, str) or not marker or not isinstance(body_md, str):
            raise PolicyConfigError("comment marker and body must be strings")
        body = f"{marker}\n{body_md}" if marker not in body_md else body_md
        existing = self._find_note(pr_number, marker)
        if existing is not None:
            self.client._send_json(
                "PUT",
                self._project_path_api(f"/merge_requests/{pr_number}/notes/{existing}"),
                {"body": body},
            )
        else:
            self.client._send_json(
                "POST",
                self._project_path_api(f"/merge_requests/{pr_number}/notes"),
                {"body": body},
            )

    def upsert_inline_comment(
        self, pr_number: int, path: str, line: int, marker: str, body_md: str
    ) -> None:
        self._check_pr_number(pr_number)
        if not isinstance(path, str) or not path:
            raise PolicyConfigError("inline comment path must be a non-empty string")
        if isinstance(line, bool) or not isinstance(line, int) or line < 1:
            raise PolicyConfigError("inline comment line must be a positive integer")
        if not isinstance(marker, str) or not marker or not isinstance(body_md, str):
            raise PolicyConfigError("comment marker and body must be strings")
        body = f"{marker}\n{body_md}" if marker not in body_md else body_md
        existing = self._find_inline_note(pr_number, marker)
        if existing is not None:
            discussion_id, note_id = existing
            self.client._send_json(
                "PUT",
                self._project_path_api(
                    f"/merge_requests/{pr_number}/discussions/"
                    f"{urllib.parse.quote(discussion_id, safe='')}/notes/{note_id}"
                ),
                {"body": body},
            )
            return
        changes, _ = self.client._get_page(
            self._project_url(f"/merge_requests/{pr_number}/changes")
        )
        if not isinstance(changes, dict):
            raise ApiBudgetError("GitLab API returned an unexpected response shape")
        refs = changes.get("diff_refs")
        if not isinstance(refs, dict):
            raise ApiBudgetError("GitLab API returned unreadable diff references")
        base_sha = refs.get("base_sha")
        start_sha = refs.get("start_sha")
        head_sha = refs.get("head_sha")
        if not all(
            isinstance(value, str) and _HEX_SHA_RE.fullmatch(value)
            for value in (base_sha, start_sha, head_sha)
        ):
            raise ApiBudgetError("GitLab API returned unreadable diff references")
        self.client._send_json(
            "POST",
            self._project_path_api(f"/merge_requests/{pr_number}/discussions"),
            {
                "body": body,
                "position": {
                    "position_type": "text",
                    "base_sha": base_sha,
                    "start_sha": start_sha,
                    "head_sha": head_sha,
                    "new_path": path,
                    "new_line": line,
                },
            },
        )

    def set_commit_status_or_check(
        self, sha: str, conclusion: str, title: str, summary: str
    ) -> None:
        if not isinstance(sha, str) or not _HEX_SHA_RE.fullmatch(sha):
            raise PolicyConfigError("commit SHA must be 40 hexadecimal characters")
        mapping = {
            "success": "success",
            "failure": "failed",
            "error": "failed",
            "pending": "pending",
        }
        state = mapping.get(conclusion, "failed")
        clean_title = str(title).replace("\r", " ").replace("\n", " ")
        clean_summary = str(summary).replace("\r", " ").replace("\n", " ")
        description = (f"{clean_title}: {clean_summary}" if clean_summary else clean_title)[:255]
        self.client._send_json(
            "POST",
            self._project_path_api(f"/statuses/{sha}"),
            {
                "state": state,
                "name": "firmsafe",
                "description": description,
            },
        )
