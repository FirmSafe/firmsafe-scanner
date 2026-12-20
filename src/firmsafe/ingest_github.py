"""GitHub REST scanner with a hard request budget (SPEC.md 4.6).

Standard library ``urllib`` only, and the only module in firmsafe that talks
to the network. Diffs and file URLs are dropped from every file record as soon
as a response is parsed. Logins are replaced by per-run pseudonymous tokens
before anything is stored in a model.

Quota numbers come from the response headers of the scan's own requests.
GitHub documents these headers as the source to rely on and warns that its
``/rate_limit`` endpoint can show other numbers for the same moment, so the
scan never reads that endpoint.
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

from firmsafe.metrics import has_human_coauthor_trailer, is_substantive_body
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
    discovered_policy,
    group_files_by_module,
    is_excluded,
)
from firmsafe.privacy import EphemeralPseudonymizer, is_bot_account
from firmsafe.vcs.checkpoint import (
    CheckpointState,
    PendingPR,
    delete_checkpoint,
    load_checkpoint,
    policy_fingerprint,
    repo_fingerprint,
    save_checkpoint,
)

DEFAULT_BASE_URL = "https://api.github.com"
DEFAULT_MAX_API_REQUESTS = 800
DEFAULT_TIMEOUT_SEC = 15.0
# A socket timeout restarts whenever a few bytes arrive, so it cannot stop a
# response that trickles. Each request also gets one total time limit, counted
# from the start of the request. It is strict while the body is read. Before
# the body arrives, each socket wait is capped by the socket timeout and by
# the total limit, and the total limit is checked as soon as the headers have
# arrived, so a connection or header phase that keeps making slow progress can
# run past the limit.
DEFAULT_TOTAL_TIMEOUT_SEC = 30.0
PER_PAGE = 100
READ_CHUNK_BYTES = 64 * 1024

# No-setup discovery (heuristic mode only). CODEOWNERS is looked for in the
# three locations GitHub documents; the tree and branch rules are read from
# the default branch.
CODEOWNERS_LOCATIONS = ("CODEOWNERS", "docs/CODEOWNERS", ".github/CODEOWNERS")
MAX_CODEOWNERS_BYTES = 256 * 1024
PREFLIGHT_MIN_REMAINING = 50
USER_AGENT = "firmsafe/0.2.0"
API_VERSION = "2022-11-28"

# Requests one pull request can need: its files, its reviews, its inline review
# comments, the comments in its conversation and its commits. Used only to
# estimate the size of a scan before the files are fetched.
REQUESTS_PER_PULL_REQUEST = 5

# The quota headers, named as GitHub sends them. Only a plain number is read
# from each; a missing or malformed header leaves the last known numbers.
RATE_LIMIT_HEADERS = ("x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset")
_HEADER_NUMBER_RE = re.compile(r"[0-9]{1,15}")

# A 100-item page is far below this; the cap stops a broken or hostile endpoint
# from exhausting memory.
MAX_RESPONSE_BYTES = 64 * 1024 * 1024

# Fixed text: a slow response is reported like every other API failure, with no timing values.
SLOW_RESPONSE_MESSAGE = "GitHub API response did not arrive within the total time limit"

# Diffs and raw file URLs must never leave the request loop of this module.
SCRUBBED_FILE_KEYS = ("patch", "raw_url", "blob_url", "contents_url")

_NEXT_LINK_RE = re.compile(r'<([^<>"]+)>\s*;\s*rel="next"')
_REPO_PART_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Aggregate outcome of one scan. ``records`` hold tokens, never logins."""

    records: tuple[PullRequestRecord, ...]
    total_merged_prs_analyzed: int
    bots_and_excluded_prs_skipped: int
    critical_path_merged_prs: int
    scanned_at: datetime
    metrics_cutoff: datetime
    privacy_cutoff: datetime
    requests_used: int
    policy: CognitivePolicy

    @property
    def repo_overview(self) -> dict[str, int | float]:
        total = self.total_merged_prs_analyzed
        share = round(100.0 * self.critical_path_merged_prs / total, 1) if total else 0.0
        return {
            "total_merged_prs_analyzed": total,
            "bots_and_excluded_prs_skipped": self.bots_and_excluded_prs_skipped,
            "critical_path_merged_prs": self.critical_path_merged_prs,
            "critical_path_pr_share_pct": share,
        }


@dataclass(frozen=True, slots=True)
class RateLimit:
    """What the response headers say about the quota of the endpoints in use.

    The values are whole numbers read from GitHub's three quota headers of the
    latest response. ``reset`` is the time, in seconds since the epoch, at
    which GitHub starts counting again. Nothing else from a header is kept.
    """

    limit: int
    remaining: int
    reset: int


@dataclass(frozen=True, slots=True)
class _ListedPullRequest:
    """One merged pull request of the window, as far as the listing shows it.

    The author is already a pseudonymous token; the login string is dropped
    as soon as the listing has been read.
    """

    number: int
    created_at: datetime
    merged_at: datetime
    author_token: str
    labels: tuple[str, ...]
    in_metrics_window: bool


@dataclass
class _ListingProgress:
    """Mutable progress of the listing, kept so a checkpoint can resume it."""

    window: list[_ListedPullRequest]
    skipped: int
    page: int


def _reset_time(reset: int) -> str:
    """When GitHub starts counting again, as ``HH:MM UTC``, or an empty string.

    The value comes from a response header and is printed only as clock time.
    A value outside what a date can hold is not printed at all.
    """
    try:
        return datetime.fromtimestamp(reset, timezone.utc).strftime("%H:%M UTC")
    except (OverflowError, OSError, ValueError):
        return ""


def long_scan_warning(
    pull_requests: int, requests_used: int, max_api_requests: int, rate_limit: RateLimit | None
) -> str | None:
    """The warning for a scan that may not fit its limits, or None when it fits.

    After the listing, every pull request still needs its files fetched, which
    takes one request. A pull request that then turns out to touch critical code paths
    files needs up to four more: reviews, inline review comments, the comments
    of its conversation and its commits. That is known only once its files
    are read, so the scan needs at least the lower and at most the upper
    number given here, apart from a few requests for pull requests whose
    listing takes more than one page.

    Two limits can stop the scan: what is left of the request budget
    (``--max-api-requests``) and the hourly quota that GitHub's response
    headers report for the endpoints in use. The scan cannot finish when the
    lower number passes a limit, and may not finish when the upper number
    does. The quota numbers are those of the latest response, so requests
    already made are not counted again.
    """
    if pull_requests <= 0:
        return None  # nothing is left to fetch
    least = pull_requests
    most = pull_requests * REQUESTS_PER_PULL_REQUEST

    budget_left = max_api_requests - requests_used
    budget_blocks = most > budget_left
    quota = rate_limit
    quota_blocks = quota is not None and most > quota.remaining
    if not (budget_blocks or quota_blocks):
        return None

    certain = least > budget_left or (quota is not None and least > quota.remaining)
    lead = "This scan cannot finish within its limits." if certain else "This scan may not finish within its limits."
    count = (
        f"{pull_requests} merged pull request{'s' if pull_requests != 1 else ''} in the window "
        f"{'need' if pull_requests != 1 else 'needs'}"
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
            f"GitHub has only {quota.remaining} of {quota.limit} requests per hour left for these "
            f"endpoints{when}"
        )
    outcome = "The scan stops with exit code 4 at the first limit reached."

    if budget_blocks:
        advice = "Raise --max-api-requests, or shorten the window with --days to need fewer requests."
    elif most <= quota.limit:
        # The scan would fit in a full hour; only the part already used is in the way.
        advice = "Run the scan again when more of the hour's quota is left, or shorten the window with --days."
    else:
        advice = "Shorten the window with --days to need fewer requests."
    return f"{lead} {size} {' and '.join(limits)}. {outcome} {advice}"


def parse_github_time(value: object, what: str) -> datetime | None:
    """Parse an ISO 8601 GitHub timestamp into an aware UTC datetime."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ApiBudgetError(f"GitHub API returned an unreadable {what} timestamp")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ApiBudgetError(f"GitHub API returned an unreadable {what} timestamp") from None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def split_repo_slug(repo: str) -> tuple[str, str]:
    """Split ``OWNER/REPO`` and reject anything that is not a repository slug."""
    if not isinstance(repo, str):
        raise PolicyConfigError("--repo must look like OWNER/REPO")
    parts = repo.strip().split("/")
    if len(parts) != 2 or not all(_REPO_PART_RE.match(part) and part not in (".", "..") for part in parts):
        raise PolicyConfigError("--repo must look like OWNER/REPO")
    return parts[0], parts[1]


def _number(item: dict[str, Any]) -> int:
    value = item.get("number")
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ApiBudgetError("GitHub API returned an unreadable pull request number")
    return value


def _user(item: dict[str, Any]) -> tuple[str, str] | None:
    """Return (login, account type) or None when the account is missing."""
    user = item.get("user")
    if not isinstance(user, dict):
        return None
    login = user.get("login")
    if not isinstance(login, str) or not login:
        return None
    kind = user.get("type")
    return login, kind if isinstance(kind, str) else ""


def _count(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def _is_plain_ref(name: str) -> bool:
    """A branch name that is safe to place in a URL path: printable ASCII, no dots only."""
    return 1 <= len(name) <= 255 and all(33 <= ord(char) < 127 for char in name) and ".." not in name


def _tree_paths(tree: Any) -> tuple[tuple[str, ...], bool]:
    """File paths from a recursive tree response, and whether the listing is complete.

    Only the ``path`` and ``type`` of each entry are read. A truncated or
    missing tree reports no paths, so the caller cannot mistake a partial
    listing for the whole repository.
    """
    if not isinstance(tree, dict) or tree.get("truncated") is not False:
        return (), False
    entries = tree.get("tree")
    if not isinstance(entries, list) or len(entries) > MAX_TREE_ENTRIES:
        return (), False
    paths = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        path = entry.get("path")
        if isinstance(path, str) and len(path) > MAX_TREE_PATH_CHARS:
            return (), False  # any entry, not only files
        if entry.get("type") == "blob" and isinstance(path, str):
            paths.append(path)
    return tuple(paths), True


def _codeowners_text(document: Any) -> str:
    """Decode a CODEOWNERS file from a contents response, or return an empty string."""
    if not isinstance(document, dict) or document.get("type") != "file":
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
        if len(raw) > MAX_CODEOWNERS_BYTES:  # the declared size is not trusted
            return ""
        return raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return ""


def _labels(item: dict[str, Any]) -> tuple[str, ...]:
    """The label names of a listed pull request."""
    labels = item.get("labels")
    if not isinstance(labels, list):
        return ()
    return tuple(
        label["name"] for label in labels if isinstance(label, dict) and isinstance(label.get("name"), str)
    )


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect, so the token is never re-sent to another URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def build_opener() -> urllib.request.OpenerDirector:
    """The only opener firmsafe uses: no redirects, default HTTPS verification."""
    return urllib.request.build_opener(NoRedirect())


class GitHubClient:
    """Read-only GitHub REST client with a hard request budget."""

    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        max_api_requests: int = DEFAULT_MAX_API_REQUESTS,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        total_timeout_sec: float = DEFAULT_TOTAL_TIMEOUT_SEC,
    ) -> None:
        base = base_url if base_url is not None else os.environ.get("GITHUB_API_URL")
        base = (base or DEFAULT_BASE_URL).strip().rstrip("/")
        parsed = urllib.parse.urlsplit(base)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or any(char.isspace() or ord(char) < 32 for char in base)
        ):
            raise PolicyConfigError("GITHUB_API_URL must be an http(s) base URL")
        if parsed.query or parsed.fragment:
            raise PolicyConfigError("GITHUB_API_URL must be a base URL without a query")

        secret = token if token is not None else os.environ.get("GITHUB_TOKEN")
        secret = secret.strip() if isinstance(secret, str) else ""
        if secret and (len(secret) > 512 or not all(33 <= ord(char) < 127 for char in secret)):
            raise PolicyConfigError("GITHUB_TOKEN contains invalid characters")

        if isinstance(max_api_requests, bool) or not isinstance(max_api_requests, int):
            raise PolicyConfigError("max_api_requests must be a positive integer")
        if max_api_requests < 1:
            raise PolicyConfigError("max_api_requests must be a positive integer")
        # NaN passes every comparison and infinity is never reached; either one
        # would switch a limit off, so both limits must be finite.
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
        self.max_api_requests = max_api_requests
        self.timeout_sec = float(timeout_sec)
        self.total_timeout_sec = float(total_timeout_sec)
        self.requests_used: int = 0
        # The quota numbers of the latest response, as described in RateLimit.
        self.rate_limit: RateLimit | None = None
        self._opener = build_opener()

    def __repr__(self) -> str:
        return f"GitHubClient(base_url={self.base_url!r}, requests_used={self.requests_used})"

    # --- Request layer ------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": API_VERSION,
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _check_budget(self) -> None:
        if self.requests_used >= self.max_api_requests:
            raise ApiBudgetError(f"API request budget of {self.max_api_requests} requests is exhausted")

    def _open(self, url: str, allow_not_found: bool = False, started: float | None = None) -> Any:
        if started is None:
            started = monotonic()
        try:
            self._check_url(url)
            request = urllib.request.Request(url, headers=self._headers(), method="GET")
            # urllib would copy the Authorization header onto any redirect target,
            # so the client uses its own opener that refuses redirects outright.
            # No single wait before the body may last longer than the total limit.
            response = self._opener.open(request, timeout=min(self.timeout_sec, self.total_timeout_sec))
        except urllib.error.HTTPError as error:
            # Never sleep or retry. The status code is safe to print; headers are not.
            if allow_not_found and error.code == 404:
                # Only the optional discovery endpoints tolerate a missing file.
                error.close()
                return None
            raise ApiBudgetError(f"GitHub API returned HTTP {error.code}") from None
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as error:
            # Fixed text only: these errors can quote the request line or a response header.
            if self._wait_ran_out(error, started):
                raise ApiBudgetError(SLOW_RESPONSE_MESSAGE) from None
            raise ApiBudgetError("GitHub API could not be reached") from None
        geturl = getattr(response, "geturl", None)
        if callable(geturl):
            landed = urllib.parse.urlsplit(str(geturl()))
            if (landed.scheme, landed.netloc) != self._origin:
                response.close()
                raise ApiBudgetError("GitHub API redirected the request to another host")
        return response

    def _wait_ran_out(self, error: BaseException, started: float) -> bool:
        """Whether a failure before the body arrived means the total time limit ran out.

        True when the limit has passed, or when the wait that timed out was
        capped by the total limit because the limit is the shorter one. A timeout
        of the plain socket timeout, or a failure of another kind, is reported
        as an unreachable API.
        """
        if monotonic() - started >= self.total_timeout_sec:
            return True
        if self.total_timeout_sec > self.timeout_sec:
            return False  # the wait was capped by the socket timeout, not by the limit
        reason = getattr(error, "reason", None)
        return isinstance(error, TimeoutError) or isinstance(reason, TimeoutError)

    def _check_url(self, url: str) -> None:
        target = urllib.parse.urlsplit(url)
        if (target.scheme, target.netloc) != self._origin or target.username or target.password:
            raise ApiBudgetError("GitHub API request pointed at another host")

    def _get_page(self, url: str, allow_not_found: bool = False) -> tuple[Any, str | None]:
        """GET one JSON document. Every request is counted before it is sent.

        With ``allow_not_found`` a 404 yields None instead of aborting.
        """
        self._check_budget()
        self.requests_used += 1
        body = b""
        link = ""
        started = monotonic()
        response = self._open(url, allow_not_found, started)
        if response is None:
            return None, None
        try:
            try:
                body = self._read_body(response, started)
                headers = getattr(response, "headers", None)
                if headers is not None:
                    try:
                        link = headers.get("Link") or ""
                    except AttributeError:
                        link = ""
                    self._read_rate_limit(headers)
            # A connection that fails while the body is read ends the scan like any
            # other read failure, with fixed text and no traceback.
            except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException):
                raise ApiBudgetError("GitHub API could not be read") from None
        finally:
            try:
                response.close()
            except Exception:
                pass
        if len(body) > MAX_RESPONSE_BYTES:
            raise ApiBudgetError("GitHub API response was too large to read")
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ApiBudgetError("GitHub API returned unreadable JSON") from None
        return data, self._next_link(link)

    def _send_json(self, method: str, path: str, payload: dict[str, Any]) -> Any:
        """Send one JSON write request inside the same budget and host guards.

        Used only by provider actions such as comments and commit statuses.
        """
        if method not in ("POST", "PATCH", "PUT"):
            raise PolicyConfigError("unsupported write method")
        self._check_budget()
        url = f"{self.base_url}{path}"
        self._check_url(url)
        self.requests_used += 1
        body = json.dumps(payload).encode("utf-8")
        headers = self._headers()
        headers["Content-Type"] = "application/json"
        started = monotonic()
        try:
            request = urllib.request.Request(url, data=body, headers=headers, method=method)
            response = self._opener.open(request, timeout=min(self.timeout_sec, self.total_timeout_sec))
        except urllib.error.HTTPError as error:
            error.close()
            raise ApiBudgetError(f"GitHub API returned HTTP {error.code}") from None
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as error:
            if self._wait_ran_out(error, started):
                raise ApiBudgetError(SLOW_RESPONSE_MESSAGE) from None
            raise ApiBudgetError("GitHub API could not be reached") from None
        try:
            geturl = getattr(response, "geturl", None)
            if callable(geturl):
                landed = urllib.parse.urlsplit(str(geturl()))
                if (landed.scheme, landed.netloc) != self._origin:
                    raise ApiBudgetError("GitHub API redirected the request to another host")
            try:
                raw = self._read_body(response, started)
            except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException):
                raise ApiBudgetError("GitHub API could not be read") from None
        finally:
            try:
                response.close()
            except Exception:
                pass
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ApiBudgetError("GitHub API response was too large to read")
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ApiBudgetError("GitHub API returned unreadable JSON") from None

    def _seconds_left(self, started: float) -> float:
        """Time left in the total time limit of a request started at ``started``."""
        return self.total_timeout_sec - (monotonic() - started)

    def _read_rate_limit(self, headers: Any) -> None:
        """Keep the quota numbers that the latest response reported.

        A header is used only when it is a plain number. When any of the three
        is missing or malformed, the numbers of the previous response stand.
        """
        numbers = []
        for name in RATE_LIMIT_HEADERS:
            try:
                raw = headers.get(name)
            except AttributeError:
                return
            if not isinstance(raw, str) or not _HEADER_NUMBER_RE.fullmatch(raw.strip()):
                return
            numbers.append(int(raw.strip()))
        self.rate_limit = RateLimit(*numbers)

    def _read_body(self, response: Any, started: float) -> bytes:
        """Read the whole response body in chunks, or stop at the total time limit.

        The limit is checked before and after every chunk, so a response that
        keeps arriving slowly is cut off once the limit has passed. The socket
        wait is shortened to the time left as well, so that a response that
        stops arriving altogether cannot hold the scan for a full socket
        timeout past the limit.

        The first check runs as soon as the headers have arrived, so the time
        spent on the connection and the headers counts against the limit.
        """
        # ``read1`` returns as soon as any bytes arrive. ``read`` would wait for a
        # full chunk, so a trickling response could hold it indefinitely. Objects
        # without ``read1`` (test doubles) are read with ``read``.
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
                # The wait was shortened to the time left, so nothing more arrived in time.
                raise ApiBudgetError(SLOW_RESPONSE_MESSAGE) from None
            left = self._seconds_left(started)
            if left <= 0:
                raise ApiBudgetError(SLOW_RESPONSE_MESSAGE)
            if not chunk:
                break
            chunks.append(chunk)
            allowed -= len(chunk)
            if allowed <= 0:
                break  # one byte over the cap is enough to refuse the response
        return b"".join(chunks)

    @staticmethod
    def _shorten_socket_wait(response: Any, seconds: float) -> None:
        """Best effort: never let one socket wait outlast the total time limit.

        urllib's timeout applies to each socket wait and restarts whenever a
        few bytes arrive. The socket is reached through the response's file
        object, through an attribute that Python does not guarantee to keep.

        Fallback: when the socket cannot be reached or changed, the limit is
        checked only between chunks, and one wait of up to the socket timeout
        (15 seconds by default) can run past the total limit.
        """
        try:
            sock = response.fp.raw._sock
            current = sock.gettimeout()
            sock.settimeout(seconds if current is None else min(seconds, current))
        except (AttributeError, OSError, TypeError, ValueError):
            pass

    def _next_link(self, link_header: str) -> str | None:
        if not isinstance(link_header, str) or not link_header:
            return None
        found = _NEXT_LINK_RE.search(link_header)
        if not found:
            return None
        next_url = found.group(1)
        # A Link header comes from the response; only plain printable ASCII URLs are followed.
        if any(not 33 <= ord(char) < 127 for char in next_url):
            raise ApiBudgetError("GitHub API pagination returned an unusable link")
        target = urllib.parse.urlsplit(next_url)
        if (target.scheme, target.netloc) != self._origin:
            # Pagination must never send the token to a host named in a response.
            raise ApiBudgetError("GitHub API pagination pointed at another host")
        return next_url

    def _pages(self, first_url: str) -> Iterator[list[Any]]:
        url: str | None = first_url
        while url:
            page, url = self._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitHub API returned an unexpected response shape")
            yield page

    @staticmethod
    def _endpoint(owner: str, repo: str, number: int = 0, resource: str = "") -> str:
        url = f"/repos/{owner}/{repo}/pulls"
        if number:
            url = f"{url}/{number}/{resource}"
        return url + f"?per_page={PER_PAGE}"

    # --- Step 0: quota check ---------------------------------------------------

    def check_rate_limit(self) -> None:
        """Abort when the endpoints in use report too little quota left.

        The numbers are those of the latest response, read by
        ``_read_rate_limit``. GitHub documents its response headers as the
        source to rely on and warns that they can differ from the
        ``/rate_limit`` endpoint, so the scan sends no request to that
        endpoint. Without quota headers, as from an API that sends none,
        nothing is checked here; the scan then still stops at the first
        request GitHub refuses.
        """
        quota = self.rate_limit
        if quota is None:
            return
        min_required = min(PREFLIGHT_MIN_REMAINING, self.max_api_requests)
        if quota.remaining < min_required:
            raise ApiBudgetError(f"Insufficient GitHub API quota remaining ({quota.remaining} < {min_required}).")

    # --- No-setup discovery --------------------------------------------------

    def _get_optional(self, url: str) -> Any:
        """GET a document that may legitimately be missing (404)."""
        data, _ = self._get_page(url, allow_not_found=True)
        return data

    def discover(self, owner: str, repo: str, policy: CognitivePolicy) -> CognitivePolicy:
        """Widen a heuristic policy with what the repository declares and contains.

        Reads only: the default branch name, restricted file paths of branch
        rules, file paths of the tree and the CODEOWNERS text. No file
        content other than CODEOWNERS is fetched, and CODEOWNERS owners are
        discarded by the parser without being kept.
        """
        if policy.policy_mode != "heuristic":
            return policy
        branch = ""
        repository = self._get_optional(f"{self.base_url}/repos/{owner}/{repo}")
        if isinstance(repository, dict):
            candidate = repository.get("default_branch")
            if isinstance(candidate, str) and _is_plain_ref(candidate):
                branch = candidate
        quoted = urllib.parse.quote(branch, safe="") if branch else ""

        branch_rules = None
        tree: Any = None
        if branch:
            branch_rules = self._get_optional(
                f"{self.base_url}/repos/{owner}/{repo}/rules/branches/{quoted}?per_page={PER_PAGE}"
            )
            tree = self._get_optional(
                f"{self.base_url}/repos/{owner}/{repo}/git/trees/{quoted}?recursive=1"
            )
        paths, complete = _tree_paths(tree)

        # Declared paths are measured against the tree and broad ones are
        # dropped, so CODEOWNERS is read only when the tree is complete, and
        # then only where the tree shows the file.
        texts = []
        if complete:
            for location in CODEOWNERS_LOCATIONS:
                if location in paths:
                    document = self._get_optional(
                        f"{self.base_url}/repos/{owner}/{repo}/contents/"
                        f"{urllib.parse.quote(location, safe='/')}"
                    )
                    text = _codeowners_text(document)
                    if text:
                        texts.append(text)

        return discovered_policy(policy, texts, branch_rules, paths, tree_complete=complete)

    # --- Step 1: the scan loop ----------------------------------------------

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
        """List merged pull requests and build scrubbed, pseudonymized records.

        The window is listed first. That takes one request per 100 closed pull
        requests and tells how many merged pull requests the window holds,
        before any file, review, comment or commit is fetched. A scan that
        then looks too long for its limits is reported through ``warn``
        before that fetching starts.

        With ``include_patches`` (the safe lane), file patches stay in memory
        while the scan runs; otherwise every patch and file URL is removed as
        soon as its response is parsed. With ``checkpoint_file``, an abort
        with exit code 4 writes the scan position and pseudonymized partial
        results to that file, and the next scan resumes from it. The file is
        deleted when a scan completes and is never exported.
        """
        owner, name = split_repo_slug(repo)
        bots = policy.exclusions.bot_authors
        exclusions = policy.exclusions.generated_and_lockfiles
        requested_fingerprint = policy_fingerprint(policy)

        saved: CheckpointState | None = None
        if checkpoint_file is not None:
            saved = load_checkpoint(checkpoint_file, policy)
            if saved is not None:
                if saved.provider != "github":
                    raise PolicyConfigError("checkpoint file is invalid")
                if saved.repo_fingerprint != repo_fingerprint(repo):
                    raise PolicyConfigError("checkpoint does not match this repository")
                if saved.requested_policy_fingerprint != requested_fingerprint:
                    raise PolicyConfigError("checkpoint does not match this scan policy")

        if saved is None:
            moment = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
            metrics_cutoff = moment - timedelta(days=policy.window_days)
            contributor_days = max(policy.privacy.contributor_window_days, policy.window_days)
            privacy_cutoff = moment - timedelta(days=contributor_days)
            pseudonymizer = EphemeralPseudonymizer()
            records: list[PullRequestRecord] = []
            analyzed = 0
            critical_path_prs = 0
            window: list[_ListedPullRequest] = []
            skipped = 0
            listing_page = 1
            phase = "discover"
        else:
            moment = saved.scanned_at
            metrics_cutoff = saved.metrics_cutoff
            privacy_cutoff = saved.privacy_cutoff
            pseudonymizer = EphemeralPseudonymizer(key=saved.key)
            records = list(saved.records)
            analyzed = saved.analyzed
            # Recompute what the stored records determine instead of trusting
            # the checkpoint count, even after validation.
            critical_path_prs = sum(
                1 for record in records if record.merged_at >= metrics_cutoff
            )
            skipped = saved.skipped
            listing_page = saved.listing_page
            phase = saved.phase
            window = []
            if phase == "fetching":
                policy = saved.effective_policy
                window = [
                    _ListedPullRequest(
                        number=item.number,
                        created_at=item.created_at,
                        merged_at=item.merged_at,
                        author_token=item.author_token,
                        labels=item.labels,
                        in_metrics_window=item.in_metrics_window,
                    )
                    for item in saved.pending
                ]
            elif phase == "listing":
                policy = saved.effective_policy
                window = [
                    _ListedPullRequest(
                        number=item.number,
                        created_at=item.created_at,
                        merged_at=item.merged_at,
                        author_token=item.author_token,
                        labels=item.labels,
                        in_metrics_window=item.in_metrics_window,
                    )
                    for item in saved.pending
                ]
            else:
                policy = policy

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
            pending_window: list[_ListedPullRequest],
            page_number: int = 1,
        ) -> None:
            if checkpoint_file is None:
                return
            state = CheckpointState(
                repo_fingerprint=repo_fingerprint(repo),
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
                policy = self.discover(owner, name, policy)
            except ApiBudgetError:
                save_progress("discover", pending_window=[], page_number=1)
                raise
            phase = "listing"
            listing_page = 1

        # Step 1a: list the window (resuming from the saved page when needed).
        if phase == "listing":
            progress = _ListingProgress(
                window=list(window),
                skipped=skipped,
                page=listing_page,
            )
            try:
                window, skipped = self._list_window(
                    owner,
                    name,
                    listing_cutoff,
                    metrics_cutoff,
                    pseudonymizer,
                    bots,
                    start_page=listing_page,
                    initial_window=tuple(window),
                    initial_skipped=skipped,
                    progress=progress,
                )
            except ApiBudgetError:
                save_progress(
                    "listing",
                    pending_window=progress.window,
                    page_number=progress.page,
                )
                raise
            phase = "fetching"

        # Step 1b: say so when the scan looks too long for its limits.
        if saved is None or saved.phase != "fetching":
            warning = long_scan_warning(len(window), self.requests_used, self.max_api_requests, self.rate_limit)
            if warning is not None and warn is not None:
                try:
                    warn(warning)
                except Exception:
                    # A warning that cannot be shown must not stop the scan.
                    pass

        # Step 1c: fetch the files of each pull request and, for one touching critical code paths,
        # its reviews, both kinds of comments and its commits.
        for index, item in enumerate(window):
            try:
                files = self._fetch_files(owner, name, item.number, include_patches=include_patches)
                kept = tuple(f for f in files if not is_excluded(f.filename, exclusions))
                if not kept:
                    if item.in_metrics_window:
                        skipped += 1
                    continue
                modules = group_files_by_module(kept, policy)
                if not modules:
                    # Fast skip: no critical code path file, so reviews, comments and commits are not fetched.
                    if item.in_metrics_window:
                        analyzed += 1
                    continue

                reviews = self._fetch_reviews(owner, name, item.number, pseudonymizer, bots)
                comments = self._fetch_comments(owner, name, item.number, pseudonymizer, bots)
                conversation = self._fetch_conversation_comments(
                    owner, name, item.number, pseudonymizer, bots
                )
                needs_metrics = item.in_metrics_window or (
                    compare_previous and item.merged_at >= previous_cutoff
                )
                commits = self._fetch_commits(owner, name, item.number) if needs_metrics else ()
                records.append(
                    PullRequestRecord(
                        created_at=item.created_at,
                        merged_at=item.merged_at,
                        author_token=item.author_token,
                        is_bot_author=False,
                        labels=item.labels,
                        files=kept,
                        reviews=reviews,
                        inline_comments=comments,
                        commits=commits,
                        conversation_comments=conversation,
                    )
                )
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
            requests_used=self.requests_used,
            policy=policy,
        )

    def _list_window(
        self,
        owner: str,
        repo: str,
        privacy_cutoff: datetime,
        metrics_cutoff: datetime,
        pseudonymizer: EphemeralPseudonymizer,
        bots: tuple[str, ...],
        *,
        start_page: int = 1,
        initial_window: tuple[_ListedPullRequest, ...] = (),
        initial_skipped: int = 0,
        progress: _ListingProgress | None = None,
    ) -> tuple[tuple[_ListedPullRequest, ...], int]:
        """List the merged pull requests of the contributor window.

        The listing is walked newest first and stops at the first pull request
        updated before the window. The quota of the endpoints in use is checked
        after every page of the listing, before the scan goes further.

        Returns the pull requests merged inside the window and written by
        people, each with its author already replaced by a pseudonymous token,
        and the number of those in the scan window that were skipped because
        a bot wrote them or because GitHub names no account for them.
        """
        window: list[_ListedPullRequest] = list(initial_window)
        skipped = initial_skipped
        url: str | None = (
            f"{self.base_url}{self._endpoint(owner, repo)}" f"&state=closed&sort=updated&direction=desc"
        )
        page_number = start_page
        if start_page > 1:
            url = f"{url}&page={start_page}"
        if progress is not None:
            progress.window = window
            progress.skipped = skipped
            progress.page = page_number
        while url:
            page, url = self._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitHub API returned an unexpected response shape")
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError("GitHub API returned an unreadable pull request")
                updated_at = parse_github_time(item.get("updated_at"), "pull request update")
                if updated_at is None or updated_at < privacy_cutoff:
                    # Newest first: nothing older can be inside the window.
                    return tuple(window), skipped
                merged_at = parse_github_time(item.get("merged_at"), "merge")
                if merged_at is None or merged_at < privacy_cutoff:
                    continue
                in_metrics_window = merged_at >= metrics_cutoff
                author = _user(item)
                if author is None or is_bot_account(author[0], author[1], bots):
                    # An account GitHub does not name is not counted as a person.
                    if in_metrics_window:
                        skipped += 1
                    continue
                window.append(
                    _ListedPullRequest(
                        number=_number(item),
                        created_at=parse_github_time(item.get("created_at"), "pull request creation") or merged_at,
                        merged_at=merged_at,
                        author_token=pseudonymizer.token(author[0]),
                        labels=_labels(item),
                        in_metrics_window=in_metrics_window,
                    )
                )
            page_number += 1
            if progress is not None:
                progress.window = window
                progress.skipped = skipped
                progress.page = page_number
            # Every listing page carries the quota numbers of the endpoints in
            # use, so a scan that cannot fit stops before any files are fetched.
            self.check_rate_limit()
        return tuple(window), skipped

    # --- Sub-resources -------------------------------------------------------

    def _fetch_files(
        self, owner: str, repo: str, number: int, *, include_patches: bool = False
    ) -> tuple[FileStat, ...]:
        files: list[FileStat] = []
        for page in self._pages(self.base_url + self._endpoint(owner, repo, number, "files")):
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError("GitHub API returned an unreadable file")
                # Immediate scrub, before anything else looks at the record.
                # With the safe lane on, the patch stays in memory; every file
                # URL is still removed at once.
                for key in SCRUBBED_FILE_KEYS:
                    if key == "patch" and include_patches:
                        continue
                    item.pop(key, None)
                filename = item.get("filename")
                if not isinstance(filename, str) or not filename:
                    continue
                files.append(
                    FileStat(
                        filename=filename,
                        additions=_count(item.get("additions")),
                        deletions=_count(item.get("deletions")),
                        # Only a status word is kept; any other value counts as a change.
                        status=item.get("status") if isinstance(item.get("status"), str) and item.get("status") else "modified",
                    )
                )
        return tuple(files)

    def _fetch_reviews(
        self, owner: str, repo: str, number: int, pseudonymizer: EphemeralPseudonymizer, bots: tuple[str, ...]
    ) -> tuple[ReviewEvent, ...]:
        events: list[ReviewEvent] = []
        for page in self._pages(self.base_url + self._endpoint(owner, repo, number, "reviews")):
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError("GitHub API returned an unreadable review")
                reviewer = _user(item)
                if reviewer is None:
                    continue
                state = item.get("state")
                submitted_at = parse_github_time(item.get("submitted_at"), "review")
                if submitted_at is None or not isinstance(state, str):
                    # Pending reviews have no submission time; they are not reviews yet.
                    continue
                events.append(
                    ReviewEvent(
                        reviewer_token=pseudonymizer.token(reviewer[0]),
                        state=state,
                        submitted_at=submitted_at,
                        # The body is reduced to one boolean here and then dropped.
                        is_substantive_body=is_substantive_body(item.get("body")),
                        is_bot=is_bot_account(reviewer[0], reviewer[1], bots),
                    )
                )
        return tuple(events)

    def _comment_events(
        self, first_url: str, pseudonymizer: EphemeralPseudonymizer, bots: tuple[str, ...], what: str
    ) -> tuple[CommentEvent, ...]:
        """Read one list of comments into events: author token, time, bot flag.

        The comment text is never looked at.
        """
        events: list[CommentEvent] = []
        for page in self._pages(first_url):
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError(f"GitHub API returned an unreadable {what}")
                commenter = _user(item)
                created_at = parse_github_time(item.get("created_at"), what)
                if commenter is None or created_at is None:
                    continue
                events.append(
                    CommentEvent(
                        author_token=pseudonymizer.token(commenter[0]),
                        created_at=created_at,
                        is_bot=is_bot_account(commenter[0], commenter[1], bots),
                    )
                )
        return tuple(events)

    def _fetch_comments(
        self, owner: str, repo: str, number: int, pseudonymizer: EphemeralPseudonymizer, bots: tuple[str, ...]
    ) -> tuple[CommentEvent, ...]:
        """Inline review comments: those attached to a line of a changed file."""
        return self._comment_events(
            self.base_url + self._endpoint(owner, repo, number, "comments"),
            pseudonymizer,
            bots,
            "comment",
        )

    def _fetch_conversation_comments(
        self, owner: str, repo: str, number: int, pseudonymizer: EphemeralPseudonymizer, bots: tuple[str, ...]
    ) -> tuple[CommentEvent, ...]:
        """Comments in the conversation of the pull request.

        GitHub serves them from the issue endpoint of the pull request. They
        are the comments that are not attached to a changed line, such as a
        question or a note from a reviewer in the discussion below the
        description.
        """
        return self._comment_events(
            f"{self.base_url}/repos/{owner}/{repo}/issues/{number}/comments?per_page={PER_PAGE}",
            pseudonymizer,
            bots,
            "conversation comment",
        )

    def _fetch_commits(self, owner: str, repo: str, number: int) -> tuple[CommitEvent, ...]:
        events: list[CommitEvent] = []
        for page in self._pages(self.base_url + self._endpoint(owner, repo, number, "commits")):
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError("GitHub API returned an unreadable commit")
                commit = item.get("commit")
                if not isinstance(commit, dict):
                    continue
                committed_at = parse_github_time(
                    (commit.get("committer") or {}).get("date") if isinstance(commit.get("committer"), dict) else None,
                    "commit",
                )
                authored = commit.get("author") if isinstance(commit.get("author"), dict) else {}
                authored_at = parse_github_time(authored.get("date"), "author") or committed_at
                if committed_at is None or authored_at is None:
                    continue
                parents = item.get("parents")
                message = commit.get("message")
                events.append(
                    CommitEvent(
                        authored_at=authored_at,
                        committed_at=committed_at,
                        is_merge_commit=isinstance(parents, list) and len(parents) > 1,
                        # The message is reduced to one boolean here and then dropped.
                        has_human_coauthor_trailer=has_human_coauthor_trailer(
                            message if isinstance(message, str) else ""
                        ),
                    )
                )
        return tuple(events)
