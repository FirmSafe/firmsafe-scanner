"""GitHub implementation of the VCS provider protocol.

The low-level HTTP client lives in :mod:`firmsafe.ingest_github`; this module
adapts it to the normalized provider records and never reads a raw account
name or commit hash into a stored model. Patches stay in memory only when a
caller passes ``include_patches=True``.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Iterator
from urllib.parse import quote

from firmsafe.ingest_github import (
    CODEOWNERS_LOCATIONS,
    PER_PAGE,
    SCRUBBED_FILE_KEYS,
    GitHubClient,
    _codeowners_text,
    _count,
    _is_plain_ref,
    _labels,
    _number,
    _tree_paths,
    _user,
    parse_github_time,
    split_repo_slug,
)
from firmsafe.models import ApiBudgetError, CognitivePolicy, PolicyConfigError
from firmsafe.policy import codeowners_patterns
from firmsafe.privacy import EphemeralPseudonymizer, is_bot_account
from firmsafe.vcs.base import ChangedFile, NormalizedPR

_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class GitHubProvider:
    """GitHub REST provider that satisfies :class:`firmsafe.vcs.base.VCSProvider`."""

    def __init__(
        self,
        repo: str,
        *,
        client: GitHubClient | None = None,
        pseudonymizer: EphemeralPseudonymizer | None = None,
        policy: CognitivePolicy | None = None,
        **client_kwargs: Any,
    ) -> None:
        self._owner, self._name = split_repo_slug(repo)
        self.client = client if client is not None else GitHubClient(**client_kwargs)
        self._pseudonymizer = pseudonymizer if pseudonymizer is not None else EphemeralPseudonymizer()
        self._bots = policy.exclusions.bot_authors if policy is not None else ()
        self._policy = policy

    @property
    def owner(self) -> str:
        return self._owner

    @property
    def repo_name(self) -> str:
        return self._name

    # --- Repository metadata and discovery ---------------------------------

    def detect_repo_metadata(self) -> dict:
        repository = self.client._get_optional(
            f"{self.client.base_url}/repos/{self._owner}/{self._name}"
        )
        branch = None
        if isinstance(repository, dict):
            candidate = repository.get("default_branch")
            if isinstance(candidate, str) and _is_plain_ref(candidate):
                branch = candidate
        return {"provider": "github", "default_branch": branch}

    def get_codeowners_and_tree(self) -> tuple[list[str], list[str]]:
        """Return CODEOWNERS path patterns and repository tree file paths.

        Owner names are dropped when the CODEOWNERS text is parsed. The tree
        is returned only when it is complete; otherwise both lists are empty.
        """
        metadata = self.detect_repo_metadata()
        branch = metadata.get("default_branch")
        if not isinstance(branch, str) or not branch:
            return [], []
        quoted = quote(branch, safe="")
        tree = self.client._get_optional(
            f"{self.client.base_url}/repos/{self._owner}/{self._name}/git/trees/{quoted}?recursive=1"
        )
        paths, complete = _tree_paths(tree)
        if not complete:
            return [], []
        patterns: list[str] = []
        seen: set[str] = set()
        for location in CODEOWNERS_LOCATIONS:
            if location not in paths:
                continue
            document = self.client._get_optional(
                f"{self.client.base_url}/repos/{self._owner}/{self._name}/contents/"
                f"{quote(location, safe='/')}"
            )
            text = _codeowners_text(document)
            if not text:
                continue
            for pattern in codeowners_patterns(text):
                if pattern not in seen:
                    seen.add(pattern)
                    patterns.append(pattern)
        return patterns, list(paths)

    # --- Pull requests ------------------------------------------------------

    def _changed_files(self, number: int, include_patches: bool) -> tuple[ChangedFile, ...]:
        files: list[ChangedFile] = []
        url = self.client.base_url + self.client._endpoint(
            self._owner, self._name, number, "files"
        )
        for page in self.client._pages(url):
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError("GitHub API returned an unreadable file")
                if include_patches:
                    for key in SCRUBBED_FILE_KEYS:
                        if key != "patch":
                            item.pop(key, None)
                    candidate = item.get("patch")
                    patch = candidate if isinstance(candidate, str) else None
                else:
                    # Immediate scrub with the safe lane disabled.
                    for key in SCRUBBED_FILE_KEYS:
                        item.pop(key, None)
                    patch = None
                filename = item.get("filename")
                if not isinstance(filename, str) or not filename:
                    continue
                status = item.get("status")
                if not isinstance(status, str) or not status:
                    status = "modified"
                files.append(
                    ChangedFile(
                        path=filename,
                        status=status,
                        additions=_count(item.get("additions")),
                        deletions=_count(item.get("deletions")),
                        patch=patch,
                    )
                )
        return tuple(files)

    def _normalized_pr(
        self, number: int, item: dict[str, Any], include_patches: bool
    ) -> NormalizedPR:
        merged_at = parse_github_time(item.get("merged_at"), "merge")
        created_at = parse_github_time(item.get("created_at"), "pull request creation")
        updated_at = parse_github_time(item.get("updated_at"), "pull request update")
        author = _user(item)
        login = author[0] if author is not None else ""
        user_type = author[1] if author is not None else ""
        is_bot = bool(author is not None and is_bot_account(login, user_type, self._bots))
        author_hmac = self._pseudonymizer.token(login) if login else self._pseudonymizer.token("")

        changed_files = self._changed_files(number, include_patches)
        reviews = self.client._fetch_reviews(
            self._owner, self._name, number, self._pseudonymizer, self._bots
        )
        inline_comments = self.client._fetch_comments(
            self._owner, self._name, number, self._pseudonymizer, self._bots
        )
        conversation_comments = self.client._fetch_conversation_comments(
            self._owner, self._name, number, self._pseudonymizer, self._bots
        )
        commits = self.client._fetch_commits(self._owner, self._name, number)

        human_reviews = [review for review in reviews if not review.is_bot]
        review_times = [review.submitted_at for review in human_reviews]
        first_review = min(review_times) if review_times else None
        approval_times = [
            review.submitted_at for review in human_reviews if review.state == "APPROVED"
        ]
        first_approval = min(approval_times) if approval_times else None

        push_times = [commit.committed_at for commit in commits]
        if push_times:
            last_push = max(push_times)
        else:
            last_push = merged_at or created_at or updated_at or datetime.fromtimestamp(0, timezone.utc)
        commits_after = 0
        if first_review is not None:
            commits_after = sum(
                1
                for commit in commits
                if not commit.is_merge_commit and commit.authored_at > first_review
            )
        return NormalizedPR(
            internal_ref_id=self._pseudonymizer.token(f"pr:{number}"),
            raw_number=number,
            author_hmac=author_hmac,
            is_bot=is_bot,
            merged_at_utc=_iso(merged_at) if merged_at is not None else None,
            last_push_at_utc=_iso(last_push),
            first_review_at_utc=_iso(first_review) if first_review is not None else None,
            first_approval_at_utc=_iso(first_approval) if first_approval is not None else None,
            comment_count=len(inline_comments) + len(conversation_comments),
            commits_after_first_review=commits_after,
            changed_files=changed_files,
        )

    def iter_merged_prs(
        self, since_utc: str, until_utc: str, include_patches: bool
    ) -> Iterator[NormalizedPR]:
        try:
            since = parse_github_time(since_utc, "window start")
            until = parse_github_time(until_utc, "window end")
        except ApiBudgetError:
            raise PolicyConfigError("scan window times must be ISO 8601 timestamps") from None
        if since is None or until is None:
            raise PolicyConfigError("a scan window needs a start and an end time")
        url: str | None = (
            f"{self.client.base_url}/repos/{self._owner}/{self._name}/pulls"
            f"?per_page={PER_PAGE}&state=closed&sort=updated&direction=desc"
        )
        while url:
            page, url = self.client._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitHub API returned an unexpected response shape")
            self.client.check_rate_limit()
            for item in page:
                if not isinstance(item, dict):
                    raise ApiBudgetError("GitHub API returned an unreadable pull request")
                updated_at = parse_github_time(item.get("updated_at"), "pull request update")
                if updated_at is None or updated_at < since:
                    return
                merged_at = parse_github_time(item.get("merged_at"), "merge")
                if merged_at is None or merged_at < since or merged_at > until:
                    continue
                yield self._normalized_pr(_number(item), item, include_patches)

    def get_single_pr(self, pr_number: int, include_patches: bool) -> NormalizedPR:
        self._check_pr_number(pr_number)
        item, _ = self.client._get_page(
            f"{self.client.base_url}/repos/{self._owner}/{self._name}/pulls/{pr_number}"
        )
        if not isinstance(item, dict):
            raise ApiBudgetError("GitHub API returned an unreadable pull request")
        return self._normalized_pr(pr_number, item, include_patches)

    # --- Writes used by later reporting features ---------------------------

    @staticmethod
    def _check_pr_number(pr_number: int) -> None:
        if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
            raise PolicyConfigError("pull request number must be a positive integer")

    def upsert_summary_comment(self, pr_number: int, marker: str, body_md: str) -> None:
        self._check_pr_number(pr_number)
        if not isinstance(marker, str) or not marker or not isinstance(body_md, str):
            raise PolicyConfigError("comment marker and body must be strings")
        body = f"{marker}\n{body_md}" if marker not in body_md else body_md
        existing = self._find_comment(
            f"/repos/{self._owner}/{self._name}/issues/{pr_number}/comments",
            marker,
        )
        if existing is not None:
            self.client._send_json(
                "PATCH", f"/repos/{self._owner}/{self._name}/issues/comments/{existing}", {"body": body}
            )
        else:
            self.client._send_json(
                "POST", f"/repos/{self._owner}/{self._name}/issues/{pr_number}/comments", {"body": body}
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
        existing = self._find_comment(
            f"/repos/{self._owner}/{self._name}/pulls/{pr_number}/comments",
            marker,
        )
        if existing is not None:
            self.client._send_json(
                "PATCH", f"/repos/{self._owner}/{self._name}/pulls/comments/{existing}", {"body": body}
            )
            return
        pull, _ = self.client._get_page(
            f"{self.client.base_url}/repos/{self._owner}/{self._name}/pulls/{pr_number}"
        )
        head = pull.get("head") if isinstance(pull, dict) else None
        sha = head.get("sha") if isinstance(head, dict) else None
        if not isinstance(sha, str) or not _HEX_SHA_RE.fullmatch(sha):
            raise ApiBudgetError("GitHub API returned an unreadable pull request head")
        self.client._send_json(
            "POST",
            f"/repos/{self._owner}/{self._name}/pulls/{pr_number}/comments",
            {"body": body, "commit_id": sha, "path": path, "line": line, "side": "RIGHT"},
        )

    def _find_comment(self, path: str, marker: str) -> int | None:
        url: str | None = f"{self.client.base_url}{path}?per_page={PER_PAGE}"
        while url:
            page, url = self.client._get_page(url)
            if not isinstance(page, list):
                raise ApiBudgetError("GitHub API returned an unexpected response shape")
            for item in page:
                if not isinstance(item, dict):
                    continue
                body = item.get("body")
                comment_id = item.get("id")
                if (
                    isinstance(body, str)
                    and marker in body
                    and isinstance(comment_id, int)
                    and not isinstance(comment_id, bool)
                ):
                    return comment_id
        return None

    def set_commit_status_or_check(
        self, sha: str, conclusion: str, title: str, summary: str
    ) -> None:
        if not isinstance(sha, str) or not _HEX_SHA_RE.fullmatch(sha):
            raise PolicyConfigError("commit SHA must be 40 hexadecimal characters")
        state = conclusion if conclusion in ("pending", "success", "failure", "error") else "failure"
        clean_title = str(title).replace("\r", " ").replace("\n", " ")
        clean_summary = str(summary).replace("\r", " ").replace("\n", " ")
        description = (f"{clean_title}: {clean_summary}" if clean_summary else clean_title)[:140]
        self.client._send_json(
            "POST",
            f"/repos/{self._owner}/{self._name}/statuses/{sha}",
            {
                "state": state,
                "context": "firmsafe",
                "description": description,
                "target_url": "",
            },
        )
