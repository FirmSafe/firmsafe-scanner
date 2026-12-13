"""GitHub REST scanner with a hard request budget (SPEC.md 4.6).

Standard library ``urllib`` only, and the only module in firmsafe that talks
to the network. Diffs and file URLs are dropped from every file record as soon
as a response is parsed. Logins are replaced by per-run pseudonymous tokens
before anything is stored in a model.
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
from typing import Any, Iterator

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
USER_AGENT = "firmsafe/0.1.0"
API_VERSION = "2022-11-28"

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
    tier_2_merged_prs: int
    scanned_at: datetime
    metrics_cutoff: datetime
    privacy_cutoff: datetime
    requests_used: int
    policy: CognitivePolicy

    @property
    def repo_overview(self) -> dict[str, int | float]:
        total = self.total_merged_prs_analyzed
        share = round(100.0 * self.tier_2_merged_prs / total, 1) if total else 0.0
        return {
            "total_merged_prs_analyzed": total,
            "bots_and_excluded_prs_skipped": self.bots_and_excluded_prs_skipped,
            "tier_2_merged_prs": self.tier_2_merged_prs,
            "tier_2_pr_share_pct": share,
        }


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

    def _seconds_left(self, started: float) -> float:
        """Time left in the total time limit of a request started at ``started``."""
        return self.total_timeout_sec - (monotonic() - started)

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

    # --- Step 0: preflight ---------------------------------------------------

    def check_rate_limit(self) -> int:
        """Abort before scanning when the remaining quota is too small."""
        data, _ = self._get_page(self.base_url + "/rate_limit")
        try:
            remaining = data["resources"]["core"]["remaining"]
        except (KeyError, TypeError):
            raise ApiBudgetError("GitHub API returned an unreadable rate limit") from None
        if isinstance(remaining, bool) or not isinstance(remaining, int):
            raise ApiBudgetError("GitHub API returned an unreadable rate limit")
        min_required = min(PREFLIGHT_MIN_REMAINING, self.max_api_requests)
        if remaining < min_required:
            raise ApiBudgetError(f"Insufficient GitHub API quota remaining ({remaining} < {min_required}).")
        return remaining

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

    def scan(self, repo: str, policy: CognitivePolicy, now: datetime | None = None) -> ScanResult:
        """List merged pull requests and build scrubbed, pseudonymized records."""
        owner, name = split_repo_slug(repo)
        moment = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
        metrics_cutoff = moment - timedelta(days=policy.window_days)
        contributor_days = max(policy.privacy.contributor_window_days, policy.window_days)
        privacy_cutoff = moment - timedelta(days=contributor_days)
        pseudonymizer = EphemeralPseudonymizer()
        bots = policy.exclusions.bot_authors
        exclusions = policy.exclusions.generated_and_lockfiles

        self.check_rate_limit()
        policy = self.discover(owner, name, policy)

        records: list[PullRequestRecord] = []
        analyzed = 0
        skipped = 0
        tier_two = 0

        listing = (
            f"{self.base_url}{self._endpoint(owner, name)}"
            f"&state=closed&sort=updated&direction=desc"
        )
        url: str | None = listing
        stop = False
        while url and not stop:
            page, url = self._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitHub API returned an unexpected response shape")
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError("GitHub API returned an unreadable pull request")
                updated_at = parse_github_time(item.get("updated_at"), "pull request update")
                if updated_at is None or updated_at < privacy_cutoff:
                    # Newest first: nothing older can be inside the window.
                    stop = True
                    break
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

                number = _number(item)
                files = self._fetch_files(owner, name, number)
                kept = tuple(f for f in files if not is_excluded(f.filename, exclusions))
                if not kept:
                    if in_metrics_window:
                        skipped += 1
                    continue
                modules = group_files_by_module(kept, policy)
                if not modules:
                    # Fast skip: no Tier-2 file, so reviews, comments and commits are not fetched.
                    if in_metrics_window:
                        analyzed += 1
                    continue

                reviews = self._fetch_reviews(owner, name, number, pseudonymizer, bots)
                comments = self._fetch_comments(owner, name, number, pseudonymizer, bots)
                commits = self._fetch_commits(owner, name, number) if in_metrics_window else ()
                created_at = parse_github_time(item.get("created_at"), "pull request creation") or merged_at
                labels = tuple(
                    label["name"]
                    for label in item.get("labels", ())
                    if isinstance(label, dict) and isinstance(label.get("name"), str)
                )
                records.append(
                    PullRequestRecord(
                        created_at=created_at,
                        merged_at=merged_at,
                        author_token=pseudonymizer.token(author[0]),
                        is_bot_author=False,
                        labels=labels,
                        files=kept,
                        reviews=reviews,
                        inline_comments=comments,
                        commits=commits,
                    )
                )
                if in_metrics_window:
                    analyzed += 1
                    tier_two += 1

        return ScanResult(
            records=tuple(records),
            total_merged_prs_analyzed=analyzed,
            bots_and_excluded_prs_skipped=skipped,
            tier_2_merged_prs=tier_two,
            scanned_at=moment,
            metrics_cutoff=metrics_cutoff,
            privacy_cutoff=privacy_cutoff,
            requests_used=self.requests_used,
            policy=policy,
        )

    # --- Sub-resources -------------------------------------------------------

    def _fetch_files(self, owner: str, repo: str, number: int) -> tuple[FileStat, ...]:
        files: list[FileStat] = []
        for page in self._pages(self.base_url + self._endpoint(owner, repo, number, "files")):
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError("GitHub API returned an unreadable file")
                # Immediate scrub, before anything else looks at the record.
                for key in SCRUBBED_FILE_KEYS:
                    item.pop(key, None)
                filename = item.get("filename")
                if not isinstance(filename, str) or not filename:
                    continue
                files.append(
                    FileStat(
                        filename=filename,
                        additions=_count(item.get("additions")),
                        deletions=_count(item.get("deletions")),
                        status=str(item.get("status") or "modified"),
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

    def _fetch_comments(
        self, owner: str, repo: str, number: int, pseudonymizer: EphemeralPseudonymizer, bots: tuple[str, ...]
    ) -> tuple[CommentEvent, ...]:
        events: list[CommentEvent] = []
        for page in self._pages(self.base_url + self._endpoint(owner, repo, number, "comments")):
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError("GitHub API returned an unreadable comment")
                commenter = _user(item)
                created_at = parse_github_time(item.get("created_at"), "comment")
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
