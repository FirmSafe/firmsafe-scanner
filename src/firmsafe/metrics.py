"""Dual suppression and rebase-safe review-compression metrics.

Every function here works on pseudonymous ``PullRequestRecord`` values that
already contain no diffs, logins or commit SHAs.
"""

from __future__ import annotations

import re
import statistics
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable

from firmsafe.models import (
    CognitivePolicy,
    FileStat,
    ModuleReport,
    PullRequestRecord,
    RiskFlag,
)
from firmsafe.models import higher_confidence_basis
from firmsafe.policy import group_files_with_basis

# A review stamped up to a minute after a commit still counts as reviewing
# that commit; this absorbs clock skew between GitHub's commit and review times.
APPROVAL_CLOCK_SKEW = timedelta(minutes=1)

MIN_SUBSTANTIVE_BODY_CHARS = 25

STOCK_PHRASES: frozenset[str] = frozenset(
    {"lgtm", "looks good to me", "looks good", "approved", "ship it", "good to merge"}
)

# Known AI coding tools: a Co-Authored-By trailer naming one is not a human pair.
AI_TOOL_MARKERS: tuple[str, ...] = (
    "claude",
    "anthropic",
    "copilot",
    "cursor",
    "openai",
    "chatgpt",
    "gemini",
    "codeium",
    "windsurf",
    "aider",
    "devin",
    "[bot]",
)

PAIR_LABELS: frozenset[str] = frozenset({"paired", "pair-programmed", "mob", "mob-programmed"})

_CHANGES_REQUESTED_OR_COMMENTED = frozenset({"CHANGES_REQUESTED", "COMMENTED"})
_COAUTHOR_RE = re.compile(r"(?i)^\s*co-authored-by:\s*(.+)$")


# --- Helper filters ----------------------------------------------------------


def is_substantive_body(body: str | None) -> bool:
    """True when a review body is long enough and is not a stock approval phrase."""
    if body is None:
        return False
    stripped = body.strip()
    if len(stripped) < MIN_SUBSTANTIVE_BODY_CHARS:
        return False
    letters = "".join(ch for ch in stripped.lower() if ch.isalnum() or ch.isspace())
    normalized = " ".join(letters.split())
    return normalized not in STOCK_PHRASES


def has_human_coauthor_trailer(commit_message: str) -> bool:
    """True when at least one Co-Authored-By trailer does not name a known AI tool."""
    if not commit_message:
        return False
    for line in commit_message.splitlines():
        match = _COAUTHOR_RE.match(line)
        if not match:
            continue
        co_author = match.group(1)
        lowered = co_author.lower()
        if any(marker in lowered for marker in AI_TOOL_MARKERS):
            continue
        return True
    return False


def is_human_paired(pr: PullRequestRecord) -> bool:
    """True when the pull request carries a pairing label or a human co-author trailer."""
    if any(label.strip().lower() in PAIR_LABELS for label in pr.labels):
        return True
    return any(commit.has_human_coauthor_trailer for commit in pr.commits)


def risk_flag_for(
    zero_comment_approval_rate: float,
    fast_uncommented_approval_rate: float,
    post_first_review_commit_ratio: float,
) -> RiskFlag:
    """Map published rates to the risk flag of SPEC.md 4.7."""
    if (
        zero_comment_approval_rate >= 0.35
        or fast_uncommented_approval_rate >= 0.20
        or post_first_review_commit_ratio < 0.15
    ):
        return "HIGH_REVIEW_COMPRESSION"
    if zero_comment_approval_rate >= 0.20 or post_first_review_commit_ratio < 0.30:
        return "MODERATE_REVIEW_COMPRESSION"
    return "HEALTHY_OVERSIGHT"


# --- Per pull request --------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PullAssessment:
    """Review-depth facts for one pull request."""

    is_paired: bool
    is_zero_comment: bool
    latency_min: float | None
    is_fast_uncommented: bool
    has_post_review_commit: bool


def assess_pull_request(pr: PullRequestRecord, policy: CognitivePolicy) -> PullAssessment:
    """Measure one pull request. Rebase-safe: only author dates are used for readiness."""
    paired = is_human_paired(pr)

    # Every comment from a person other than the author counts, whether it is
    # an inline review comment or a comment in the conversation.
    feedback_times: list[datetime] = []
    for comment in pr.inline_comments + pr.conversation_comments:
        if not comment.is_bot and comment.author_token != pr.author_token:
            feedback_times.append(comment.created_at)
    for review in pr.reviews:
        if review.is_bot or review.reviewer_token == pr.author_token:
            continue
        if review.state in _CHANGES_REQUESTED_OR_COMMENTED or review.is_substantive_body:
            feedback_times.append(review.submitted_at)
    substantive_count = len(feedback_times)

    approvals = [
        review
        for review in pr.reviews
        if not review.is_bot
        and review.reviewer_token != pr.author_token
        and review.state == "APPROVED"
        and review.submitted_at <= pr.merged_at
    ]

    is_zero_comment = bool(approvals) and substantive_count == 0 and not paired

    latency_min: float | None = None
    if approvals:
        t_approval = max(review.submitted_at for review in approvals)
        prior_commits = [
            commit
            for commit in pr.commits
            if not commit.is_merge_commit and commit.committed_at <= t_approval + APPROVAL_CLOCK_SKEW
        ]
        if prior_commits:
            # "Update branch (rebase)" rewrites committed_at but keeps authored_at,
            # so readiness is the later of authoring and the pull request opening.
            last_ready = max(
                max(commit.authored_at, pr.created_at) for commit in prior_commits
            )
            latency_min = max(0.0, (t_approval - last_ready).total_seconds() / 60.0)

    is_fast_uncommented = (
        latency_min is not None
        and latency_min < policy.thresholds.fast_approval_minutes
        and substantive_count == 0
        and not paired
    )

    has_post_review_commit = False
    if feedback_times:
        t_first_feedback = min(feedback_times)
        # authored_at, not committed_at: a pure branch-update rebase must not
        # masquerade as review rework.
        has_post_review_commit = any(
            not commit.is_merge_commit and commit.authored_at > t_first_feedback
            for commit in pr.commits
        )

    return PullAssessment(
        is_paired=paired,
        is_zero_comment=is_zero_comment,
        latency_min=latency_min,
        is_fast_uncommented=is_fast_uncommented,
        has_post_review_commit=has_post_review_commit,
    )


# --- Per module --------------------------------------------------------------


def _is_large(files: tuple[FileStat, ...], policy: CognitivePolicy) -> bool:
    """Whether a module change is large and contains more than a code removal.

    A deletion-dominated change (at most one added line per 100 deleted lines)
    is not evidence of review depth for new or changed code. The integer form
    avoids floating-point boundary differences.
    """
    additions = sum(item.additions for item in files)
    deletions = sum(item.deletions for item in files)
    if additions * 100 <= deletions:
        return False
    return additions + deletions >= policy.thresholds.large_pr_net_loc


def _change_signature(pr: PullRequestRecord) -> tuple[tuple[str, int, int, str], ...]:
    """The full non-excluded file statistics of a PR, in canonical order."""
    return tuple(
        sorted(
            (item.filename, item.additions, item.deletions, item.status)
            for item in pr.files
        )
    )


def _pr_order(pr: PullRequestRecord) -> tuple:
    return (pr.created_at, pr.merged_at, _change_signature(pr))


def _is_change_copy(first: PullRequestRecord, second: PullRequestRecord) -> bool:
    """Recognize a ported change without reading branch names or source text.

    Exact file statistics are strong enough evidence across authors. When the
    statistics differ, require one author and nested whole-PR file sets: ports
    often gain or lose branch-specific files, while unrelated work by different
    people on the same files does not collapse into one sample.
    """
    if _change_signature(first) == _change_signature(second):
        return True
    if first.author_token != second.author_token:
        return False
    first_paths = {item.filename for item in first.files}
    second_paths = {item.filename for item in second.files}
    return first_paths <= second_paths or second_paths <= first_paths


def _fold_change_copies(
    candidates: list[tuple[PullRequestRecord, tuple[FileStat, ...]]],
) -> tuple[list[tuple[PullRequestRecord, tuple[FileStat, ...]]], int]:
    """Keep the earliest PR of each connected copy group and count the rest."""
    ordered = sorted(candidates, key=lambda item: _pr_order(item[0]))
    parents = list(range(len(ordered)))

    def find(index: int) -> int:
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    def union(first: int, second: int) -> None:
        first_root = find(first)
        second_root = find(second)
        if first_root != second_root:
            parents[second_root] = first_root

    for index, (pr, _files) in enumerate(ordered):
        for earlier in range(index):
            if _is_change_copy(pr, ordered[earlier][0]):
                union(earlier, index)

    groups: dict[int, list[tuple[PullRequestRecord, tuple[FileStat, ...]]]] = {}
    for index, item in enumerate(ordered):
        groups.setdefault(find(index), []).append(item)
    representatives = [min(group, key=lambda item: _pr_order(item[0])) for group in groups.values()]
    representatives.sort(key=lambda item: _pr_order(item[0]))
    return representatives, len(candidates) - len(representatives)


def compute_module_reports(
    records: Iterable[PullRequestRecord],
    policy: CognitivePolicy,
    metrics_cutoff: datetime,
    privacy_cutoff: datetime,
    *,
    metrics_end: datetime | None = None,
) -> list[ModuleReport]:
    """Build one ModuleReport per critical code path module (SPEC.md 4.7).

    ``records`` are merged pull requests from the contributor window
    (``merged_at >= privacy_cutoff``). Contributor counting (k) uses the
    whole contributor window; the large pull request sample (N) and every
    metric use only pull requests merged at or after ``metrics_cutoff``.
    """
    touched: dict[str, list[tuple[PullRequestRecord, tuple[FileStat, ...]]]] = {}
    contributors: dict[str, set[str]] = {}
    bases: dict[str, str] = {}

    for pr in records:
        if pr.merged_at is None or pr.merged_at < privacy_cutoff:
            continue
        if pr.is_bot_author:
            continue
        buckets = group_files_with_basis(pr.files, policy)
        for module, (files, basis) in buckets.items():
            touched.setdefault(module, []).append((pr, files))
            known = bases.get(module)
            bases[module] = basis if known is None else higher_confidence_basis(known, basis)
            tokens = contributors.setdefault(module, set())
            tokens.add(pr.author_token)
            for review in pr.reviews:
                if not review.is_bot:
                    tokens.add(review.reviewer_token)
            for comment in pr.inline_comments + pr.conversation_comments:
                if not comment.is_bot:
                    tokens.add(comment.author_token)

    reports: list[ModuleReport] = []
    for module in sorted(touched):
        # Rule 1: k-anonymity over the contributor window.
        if len(contributors[module]) < policy.privacy.min_distinct_contributors_k:
            reports.append(
                ModuleReport(module_path=module, status="SUPPRESSED_K_ANONYMITY", basis=bases[module])
            )
            continue

        # Rule 2: minimum sample of large critical code path pull requests in the scan window.
        candidates = [
            (pr, files)
            for pr, files in touched[module]
            if pr.merged_at >= metrics_cutoff
            and (metrics_end is None or pr.merged_at < metrics_end)
            and _is_large(files, policy)
        ]
        qualifying, folded_count = _fold_change_copies(candidates)
        count = len(qualifying)
        if count < policy.privacy.min_large_prs_n:
            reports.append(
                ModuleReport(module_path=module, status="SUPPRESSED_LOW_SAMPLE", basis=bases[module])
            )
            continue

        zero_comment = 0
        fast_uncommented = 0
        latencies: list[float] = []
        post_review_commits = 0
        for pr, _files in qualifying:
            result = assess_pull_request(pr, policy)
            zero_comment += int(result.is_zero_comment)
            fast_uncommented += int(result.is_fast_uncommented)
            post_review_commits += int(result.has_post_review_commit)
            if result.latency_min is not None:
                latencies.append(result.latency_min)

        zero_rate = round(zero_comment / count, 3)
        fast_rate = round(fast_uncommented / count, 3)
        post_ratio = round(post_review_commits / count, 3)
        median = round(float(statistics.median(latencies)), 1) if latencies else None
        reports.append(
            ModuleReport(
                module_path=module,
                status="REPORTED",
                large_critical_path_pr_count=count,
                folded_duplicate_pr_count=folded_count,
                zero_comment_approval_rate=zero_rate,
                fast_uncommented_approval_rate=fast_rate,
                median_last_push_to_approval_min=median,
                post_first_review_commit_ratio=post_ratio,
                risk_flag=risk_flag_for(zero_rate, fast_rate, post_ratio),
                basis=bases[module],
            )
        )
    return reports


# --- Period-over-period drift and continuity ---------------------------------


def compute_module_concentration(
    records: Iterable[PullRequestRecord],
    policy: CognitivePolicy,
    privacy_cutoff: datetime,
) -> dict[str, dict[str, object]]:
    """Return per-module contributor concentration over the contributor window.

    The share is the number of pull requests in which one pseudonymous token
    took part (as author, reviewer or commenter), divided by all token
    participations for the module. No token itself leaves this function.
    """
    counts: dict[str, dict[str, int]] = {}
    bases: dict[str, str] = {}
    for pr in records:
        if pr.merged_at is None or pr.merged_at < privacy_cutoff or pr.is_bot_author:
            continue
        buckets = group_files_with_basis(pr.files, policy)
        for module, (_files, basis) in buckets.items():
            known = bases.get(module)
            bases[module] = basis if known is None else higher_confidence_basis(known, basis)
            tokens: set[str] = {pr.author_token}
            for review in pr.reviews:
                if not review.is_bot:
                    tokens.add(review.reviewer_token)
            for comment in pr.inline_comments + pr.conversation_comments:
                if not comment.is_bot:
                    tokens.add(comment.author_token)
            module_counts = counts.setdefault(module, {})
            for token in tokens:
                module_counts[token] = module_counts.get(token, 0) + 1

    result: dict[str, dict[str, object]] = {}
    for module in sorted(counts):
        module_counts = counts[module]
        total = sum(module_counts.values())
        top_share = max(module_counts.values()) / total if total else 0.0
        if top_share < 0.5:
            bucket = "under_50_pct"
        elif top_share < 0.8:
            bucket = "50_to_79_pct"
        else:
            bucket = "80_pct_or_more"
        result[module] = {
            "top_share": top_share,
            "bucket": bucket,
            "single_maintainer": len(module_counts) == 1 or top_share >= 0.8,
            "concentration_risk": (
                "MODERATE_CONCENTRATION" if top_share > 0.70 else "HEALTHY"
            ),
            "basis": bases[module],
        }
    return result


def compute_diligence_continuity(
    records: Iterable[PullRequestRecord],
    policy: CognitivePolicy,
    privacy_cutoff: datetime,
) -> dict[str, object]:
    """Aggregate continuity counts for diligence mode (no identifiers, no rankings)."""
    concentration = compute_module_concentration(records, policy, privacy_cutoff)
    buckets = {"under_50_pct": 0, "50_to_79_pct": 0, "80_pct_or_more": 0}
    single_maintainer = 0
    unowned = 0
    for data in concentration.values():
        buckets[str(data["bucket"])] = buckets.get(str(data["bucket"]), 0) + 1
        if data["single_maintainer"]:
            single_maintainer += 1
        if data["basis"] not in ("CODEOWNERS", "COGNITIVE_MD"):
            unowned += 1
    return {
        "single_maintainer_module_count": single_maintainer,
        "unowned_critical_path_module_count": unowned,
        "modules_by_concentration_bucket": buckets,
    }


def compute_drift_delta(current: ModuleReport, previous: ModuleReport | None) -> dict | None:
    """Compare a reported module with its previous-window report.

    A previous report that was suppressed has no numbers, so it yields no
    delta; this keeps the previous window's small-sample suppression intact.
    """
    if current.status != "REPORTED" or previous is None or previous.status != "REPORTED":
        return None
    if current.zero_comment_approval_rate is None or previous.zero_comment_approval_rate is None:
        return None
    zero_delta = round(current.zero_comment_approval_rate - previous.zero_comment_approval_rate, 3)
    median_delta: float | None = None
    if (
        current.median_last_push_to_approval_min is not None
        and previous.median_last_push_to_approval_min is not None
    ):
        median_delta = round(
            current.median_last_push_to_approval_min - previous.median_last_push_to_approval_min,
            1,
        )
    if zero_delta > 0 or (median_delta is not None and median_delta > 0):
        direction = "DEGRADING"
    elif zero_delta < 0 or (median_delta is not None and median_delta < 0):
        direction = "IMPROVING"
    else:
        direction = "STABLE"
    return {
        "zero_comment_approval_rate_delta": zero_delta,
        "median_approval_min_delta": median_delta,
        "direction": direction,
    }
