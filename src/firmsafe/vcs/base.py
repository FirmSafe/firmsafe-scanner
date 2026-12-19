"""Unified VCS provider protocol and normalized models.

``NormalizedPR`` keeps what the review-depth and compliance lanes need. The
raw pull request number stays in memory for API calls only and is never
written to an export. A ``ChangedFile`` carries a patch only when the caller
asked for patches (the safe lane); with the safe lane off, ``patch`` is always
``None``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator, Optional, Protocol, runtime_checkable


@dataclass(frozen=True, slots=True)
class ChangedFile:
    path: str
    status: str  # "added" | "modified" | "removed" | "renamed"
    additions: int
    deletions: int
    patch: Optional[str] = None  # set only while the safe lane is enabled

    def __post_init__(self) -> None:
        if not isinstance(self.path, str) or not self.path:
            raise ValueError("path must be a non-empty string")
        if not isinstance(self.status, str) or not self.status:
            raise ValueError("status must be a non-empty string")
        for name in ("additions", "deletions"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if self.patch is not None and not isinstance(self.patch, str):
            raise ValueError("patch must be a string or None")


@dataclass(frozen=True, slots=True)
class NormalizedPR:
    internal_ref_id: str  # volatile HMAC of the pull request number
    raw_number: int  # in-memory only, for VCS API calls
    author_hmac: str
    is_bot: bool
    merged_at_utc: Optional[str]
    last_push_at_utc: str
    first_review_at_utc: Optional[str]
    first_approval_at_utc: Optional[str]
    comment_count: int
    commits_after_first_review: int
    changed_files: tuple[ChangedFile, ...]

    def __post_init__(self) -> None:
        if isinstance(self.raw_number, bool) or not isinstance(self.raw_number, int) or self.raw_number < 1:
            raise ValueError("raw_number must be a positive integer")
        for name in ("comment_count", "commits_after_first_review"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not isinstance(self.changed_files, tuple):
            raise ValueError("changed_files must be a tuple")


@runtime_checkable
class VCSProvider(Protocol):
    """What every VCS backend provides to the analysis lanes."""

    def detect_repo_metadata(self) -> dict: ...

    def get_codeowners_and_tree(self) -> tuple[list[str], list[str]]: ...

    def iter_merged_prs(
        self, since_utc: str, until_utc: str, include_patches: bool
    ) -> Iterator[NormalizedPR]: ...

    def get_single_pr(self, pr_number: int, include_patches: bool) -> NormalizedPR: ...

    def upsert_summary_comment(self, pr_number: int, marker: str, body_md: str) -> None: ...

    def upsert_inline_comment(
        self, pr_number: int, path: str, line: int, marker: str, body_md: str
    ) -> None: ...

    def set_commit_status_or_check(
        self, sha: str, conclusion: str, title: str, summary: str
    ) -> None: ...
