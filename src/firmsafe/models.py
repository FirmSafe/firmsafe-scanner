"""Domain models and canonical exit codes for firmsafe.

No class in this module holds source diffs, file contents, raw account
logins, raw pull request numbers or raw commit SHAs. Only pseudonymous
tokens, timestamps, labels and aggregate counts are carried.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from firmsafe.verify_export import VerificationFailure

# --- Canonical exit codes (SPEC.md 2.2) -------------------------------------

EXIT_OK = 0
EXIT_HIGH_RISK = 1
EXIT_VERIFY_FAIL = 2
EXIT_CONFIG_ERROR = 3
EXIT_API_BUDGET = 4

# --- Threshold floors (never lowered) --------------------------------------

MIN_K_FLOOR = 3
MIN_N_FLOOR = 3
MIN_CONTRIBUTOR_WINDOW_DAYS = 90
MAX_WINDOW_DAYS = 366

# --- Exceptions ------------------------------------------------------------


class FirmSafeError(Exception):
    """Base class for every error firmsafe reports to the operator."""


class PolicyConfigError(FirmSafeError):
    """Invalid CLI flags or invalid COGNITIVE.md. Exits with EXIT_CONFIG_ERROR."""


class ApiBudgetError(FirmSafeError):
    """GitHub quota, request budget or HTTP failure. Exits with EXIT_API_BUDGET."""


class ExportVerificationError(FirmSafeError, VerificationFailure):
    """The JSON export failed verification. Exits with EXIT_VERIFY_FAIL.

    Carries only a fixed rule ID and a sanitized path (see verify_export).
    """


# --- Validation helpers -----------------------------------------------------


def _require_aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime):
        raise ValueError(f"{name} must be a datetime")
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError(f"{name} must be timezone-aware")


def _require_int(value: object, name: str) -> None:
    # bool is a subclass of int; a YAML `true` must never pass as a threshold.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")


# --- Configuration ----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PrivacyConfig:
    min_distinct_contributors_k: int = MIN_K_FLOOR
    min_large_prs_n: int = MIN_N_FLOOR
    contributor_window_days: int = 180

    def __post_init__(self) -> None:
        _require_int(self.min_distinct_contributors_k, "min_distinct_contributors_k")
        _require_int(self.min_large_prs_n, "min_large_prs_n")
        _require_int(self.contributor_window_days, "contributor_window_days")
        if self.min_distinct_contributors_k < MIN_K_FLOOR:
            raise PolicyConfigError("min_distinct_contributors_k must be at least 3")
        if self.min_large_prs_n < MIN_N_FLOOR:
            raise PolicyConfigError("min_large_prs_n must be at least 3")
        if self.contributor_window_days < MIN_CONTRIBUTOR_WINDOW_DAYS:
            raise PolicyConfigError("contributor_window_days must be at least 90")


@dataclass(frozen=True, slots=True)
class ThresholdsConfig:
    large_pr_net_loc: int = 200
    fast_approval_minutes: float = 3.0

    def __post_init__(self) -> None:
        _require_int(self.large_pr_net_loc, "large_pr_net_loc")
        if isinstance(self.fast_approval_minutes, bool) or not isinstance(
            self.fast_approval_minutes, (int, float)
        ):
            raise PolicyConfigError("fast_approval_minutes must be a number")
        if self.large_pr_net_loc < 1:
            raise PolicyConfigError("large_pr_net_loc must be at least 1")
        if self.fast_approval_minutes <= 0:
            raise PolicyConfigError("fast_approval_minutes must be above 0")
        object.__setattr__(self, "fast_approval_minutes", float(self.fast_approval_minutes))


@dataclass(frozen=True, slots=True)
class ExclusionsConfig:
    bot_authors: tuple[str, ...] = ()
    generated_and_lockfiles: tuple[str, ...] = ()


# How a Tier-2 module was found. Lower rank means higher confidence.
BASIS_COGNITIVE_MD = "COGNITIVE_MD"
BASIS_CODEOWNERS = "CODEOWNERS"
BASIS_BRANCH_RULE = "BRANCH_RULE"
BASIS_FILE_TREE = "FILE_TREE"
BASIS_KEYWORD = "KEYWORD"
TIER2_BASES: tuple[str, ...] = (
    BASIS_COGNITIVE_MD,
    BASIS_CODEOWNERS,
    BASIS_BRANCH_RULE,
    BASIS_FILE_TREE,
    BASIS_KEYWORD,
)
BASIS_RANK: dict[str, int] = {name: rank for rank, name in enumerate(TIER2_BASES)}


def higher_confidence_basis(first: str, second: str) -> str:
    """Return the better-founded of two bases when both found one module."""
    return first if BASIS_RANK[first] <= BASIS_RANK[second] else second


@dataclass(frozen=True, slots=True)
class TierRule:
    raw_pattern: str
    static_prefix: str | None
    regex: re.Pattern[str]
    basis: str = BASIS_COGNITIVE_MD
    # True for the built-in folder keywords only: they match a folder name in
    # any letter case. A pattern from a policy file or a declaration matches
    # as it is written.
    ignore_case: bool = False

    def __post_init__(self) -> None:
        if self.basis not in BASIS_RANK:
            raise ValueError("unknown Tier-2 basis")
        if not isinstance(self.ignore_case, bool):
            raise ValueError("ignore_case must be true or false")
        if bool(self.regex.flags & re.IGNORECASE) != self.ignore_case:
            raise ValueError("the compiled pattern and ignore_case must agree")


@dataclass(frozen=True, slots=True)
class CognitivePolicy:
    spec_version: str
    policy_owner: str
    window_days: int
    policy_mode: Literal["explicit", "heuristic"]
    privacy: PrivacyConfig
    thresholds: ThresholdsConfig
    tier_2_rules: tuple[TierRule, ...]
    exclusions: ExclusionsConfig

    def __post_init__(self) -> None:
        if self.policy_mode not in ("explicit", "heuristic"):
            raise PolicyConfigError("policy_mode must be 'explicit' or 'heuristic'")
        _require_int(self.window_days, "window_days")
        if not 1 <= self.window_days <= MAX_WINDOW_DAYS:
            raise PolicyConfigError("window_days must be between 1 and 366")
        if not isinstance(self.spec_version, str) or not self.spec_version.strip():
            raise PolicyConfigError("spec_version is required")
        if not isinstance(self.policy_owner, str) or not self.policy_owner.strip():
            raise PolicyConfigError("policy_owner is required")
        if not self.tier_2_rules:
            raise PolicyConfigError("tiers.tier_2_critical.paths must not be empty")
        for rule in self.tier_2_rules:
            if not isinstance(rule, TierRule):
                raise PolicyConfigError("tier_2_rules must contain TierRule values")
        if self.policy_mode == "explicit" and any(
            rule.basis != BASIS_COGNITIVE_MD for rule in self.tier_2_rules
        ):
            raise PolicyConfigError("an explicit policy may only use COGNITIVE.md rules")

    @property
    def contributor_window_days(self) -> int:
        """Contributors are always counted over at least the scan window."""
        return max(self.privacy.contributor_window_days, self.window_days)


# --- Pull request facts (already scrubbed and pseudonymized) ---------------


@dataclass(frozen=True, slots=True)
class FileStat:
    filename: str
    additions: int
    deletions: int
    status: str


@dataclass(frozen=True, slots=True)
class ReviewEvent:
    reviewer_token: str
    state: str
    submitted_at: datetime
    is_substantive_body: bool
    is_bot: bool

    def __post_init__(self) -> None:
        _require_aware(self.submitted_at, "submitted_at")


@dataclass(frozen=True, slots=True)
class CommentEvent:
    """One comment, reduced to what the metrics need.

    The same type is used for an inline review comment and for a comment in
    the pull request conversation. The comment text is never kept.
    """

    author_token: str
    created_at: datetime
    is_bot: bool

    def __post_init__(self) -> None:
        _require_aware(self.created_at, "created_at")


@dataclass(frozen=True, slots=True)
class CommitEvent:
    authored_at: datetime
    committed_at: datetime
    is_merge_commit: bool
    has_human_coauthor_trailer: bool

    def __post_init__(self) -> None:
        _require_aware(self.authored_at, "authored_at")
        _require_aware(self.committed_at, "committed_at")


@dataclass(frozen=True, slots=True)
class PullRequestRecord:
    created_at: datetime
    merged_at: datetime
    author_token: str
    is_bot_author: bool
    labels: tuple[str, ...]
    files: tuple[FileStat, ...]
    reviews: tuple[ReviewEvent, ...]
    inline_comments: tuple[CommentEvent, ...]
    commits: tuple[CommitEvent, ...]
    # Comments in the pull request conversation, as opposed to inline review
    # comments. Both kinds count as feedback. Neither field has a default, so
    # a record is never built without both kinds being stated.
    conversation_comments: tuple[CommentEvent, ...]

    def __post_init__(self) -> None:
        _require_aware(self.created_at, "created_at")
        _require_aware(self.merged_at, "merged_at")
        for name in (
            "labels",
            "files",
            "reviews",
            "inline_comments",
            "commits",
            "conversation_comments",
        ):
            if not isinstance(getattr(self, name), tuple):
                raise ValueError(f"{name} must be a tuple")

# --- Output -----------------------------------------------------------------


ModuleStatus = Literal["REPORTED", "SUPPRESSED_K_ANONYMITY", "SUPPRESSED_LOW_SAMPLE"]
RiskFlag = Literal[
    "HIGH_REVIEW_COMPRESSION", "MODERATE_REVIEW_COMPRESSION", "HEALTHY_OVERSIGHT"
]


@dataclass(frozen=True, slots=True)
class ModuleReport:
    module_path: str
    status: ModuleStatus
    large_tier2_pr_count: int | None = None
    folded_duplicate_pr_count: int | None = None
    zero_comment_approval_rate: float | None = None
    fast_uncommented_approval_rate: float | None = None
    median_last_push_to_approval_min: float | None = None
    post_first_review_commit_ratio: float | None = None
    risk_flag: RiskFlag | None = None
    basis: str | None = None

    def __post_init__(self) -> None:
        if self.status not in ("REPORTED", "SUPPRESSED_K_ANONYMITY", "SUPPRESSED_LOW_SAMPLE"):
            raise ValueError("unknown module status")
        if self.basis not in BASIS_RANK:
            # Every module must say what found it, suppressed or not.
            raise ValueError("a module must name the basis that found it")
        if self.status == "REPORTED":
            numeric = (
                self.large_tier2_pr_count,
                self.folded_duplicate_pr_count,
                self.zero_comment_approval_rate,
                self.fast_uncommented_approval_rate,
                self.post_first_review_commit_ratio,
                self.risk_flag,
            )
            if any(v is None for v in numeric):
                raise ValueError("a REPORTED module must carry every metric and a risk flag")
        else:
            if any(
                v is not None
                for v in (
                    self.large_tier2_pr_count,
                    self.folded_duplicate_pr_count,
                    self.zero_comment_approval_rate,
                    self.fast_uncommented_approval_rate,
                    self.median_last_push_to_approval_min,
                    self.post_first_review_commit_ratio,
                    self.risk_flag,
                )
            ):
                raise ValueError("a suppressed module must not carry any metric")

    @property
    def is_suppressed(self) -> bool:
        return self.status != "REPORTED"
