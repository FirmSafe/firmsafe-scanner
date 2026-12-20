"""Dual suppression, rebase vs rubber-stamp fixtures, pair trailers and medians."""

from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta

import pytest

from conftest import make_comment, make_commit, make_file, make_pr, make_review, utc
from firmsafe.metrics import (
    assess_pull_request,
    compute_module_reports,
    has_human_coauthor_trailer,
    is_human_paired,
    is_substantive_body,
    risk_flag_for,
)
from firmsafe.models import (
    BASIS_CODEOWNERS,
    BASIS_FILE_TREE,
    ModuleReport,
    PolicyConfigError,
    PullRequestRecord,
)
from firmsafe.policy import (
    assign_module,
    group_files_with_basis,
    heuristic_policy,
    make_critical_path_rule,
    policy_from_mapping,
)

NOW = utc("2026-10-05T12:00:00")
METRICS_CUTOFF = NOW - timedelta(days=90)
PRIVACY_CUTOFF = NOW - timedelta(days=180)

BILLING = "services/billing"
AUTH = "services/auth"

POLICY = policy_from_mapping(
    {
        "spec_version": "0.1",
        "policy_owner": "team",
        "window_days": 90,
        "critical_paths": ["services/billing/**", "services/auth/**"],
    }
)


def large_file(path: str, loc: int = 300):
    half = loc // 2
    return make_file(path, additions=half, deletions=loc - half)


def large_pr(
    author: str = "tok-a",
    created_at: datetime | None = None,
    merged_at: datetime | None = None,
    reviews: tuple = (),
    inline_comments: tuple = (),
    commits: tuple | None = None,
    labels: tuple[str, ...] = (),
    files: tuple | None = None,
    is_bot_author: bool = False,
) -> PullRequestRecord:
    """A large billing pull request. The only commit is ready when the PR opens."""
    merged = merged_at or NOW - timedelta(hours=1)
    created = created_at or merged - timedelta(hours=2)
    return make_pr(
        created_at=created,
        merged_at=merged,
        author_token=author,
        is_bot_author=is_bot_author,
        labels=labels,
        files=files or (large_file(f"{BILLING}/{author}-app.py"),),
        reviews=reviews,
        inline_comments=inline_comments,
        commits=commits if commits is not None else (make_commit(authored_at=created),),
    )


def reports(prs: list[PullRequestRecord], policy=POLICY) -> dict[str, ModuleReport]:
    return {
        report.module_path: report
        for report in compute_module_reports(prs, policy, METRICS_CUTOFF, PRIVACY_CUTOFF)
    }


# --- Helper filters ----------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        None,
        "",
        "   ",
        "lgtm",
        "LGTM!",
        "Looks good to me.",
        "looks-good",
        "Approved",
        "Ship it",
        "Good to merge, thanks.",
        "s" * 24,
    ],
)
def test_stock_phrases_and_short_bodies_are_not_substantive(body):
    assert is_substantive_body(body) is False


@pytest.mark.parametrize(
    "body",
    [
        "s" * 25,
        "Please rename this function and add a test for the empty cart case.",
        "lgtm but please also add a unit test for the retry path",
    ],
)
def test_long_or_specific_bodies_are_substantive(body):
    assert is_substantive_body(body) is True


@pytest.mark.parametrize(
    "message",
    [
        "",
        "Fix billing rounding",
        "Fix billing rounding\n\nCo-Authored-By: Claude <noreply@anthropic.com>",
        "Co-Authored-By: Copilot <copilot@github.com>",
        "co-authored-by: ChatGPT <noreply@openai.com>",
        "Co-authored-by: renovate[bot] <renovate[bot]@users.noreply.github.com>",
        "Co-authored-by: Gemini <gemini@google.com>",
        "Co-Authored-By: Devin <devin@cognition.ai>",
    ],
)
def test_ai_and_bot_trailers_are_not_a_human_pair(message):
    assert has_human_coauthor_trailer(message) is False


@pytest.mark.parametrize(
    "message",
    [
        "Fix billing rounding\n\nCo-authored-by: Dana Kim <dana@example.com>",
        "Co-Authored-By: Dana Kim <dana@example.com>",
        "Fix\nCo-Authored-By: Claude <noreply@anthropic.com>\nCo-authored-by: Dana <dana@example.com>",
        "  co-authored-by: Dana Kim <dana@example.com>  ",
    ],
)
def test_human_trailers_are_a_pair(message):
    assert has_human_coauthor_trailer(message) is True


def test_inline_co_author_line_without_trailer_shape_is_ignored():
    assert has_human_coauthor_trailer("see Co-authored-by: Dana elsewhere") is False


@pytest.mark.parametrize("label", ["paired", "PAIRED", "pair-programmed", "mob", "mob-programmed"])
def test_pairing_labels(label):
    assert is_human_paired(large_pr(labels=(label,))) is True


def test_pairing_needs_a_label_or_human_trailer():
    assert is_human_paired(large_pr()) is False
    assert is_human_paired(large_pr(labels=("bug",))) is False
    assert is_human_paired(
        make_pr(
            created_at=NOW,
            merged_at=NOW,
            commits=(make_commit(NOW, has_human_coauthor_trailer=True),),
        )
    )


# --- Fixture A: post-open pure rebase ----------------------------------------


def rebased_pr(comment_at: datetime | None = None) -> PullRequestRecord:
    """Opened Mon 09:00, authored 08:55, 'Update branch' at 13:00, approved 13:01."""
    return make_pr(
        created_at=utc("2026-10-05T09:00:00"),
        merged_at=utc("2026-10-05T13:05:00"),
        author_token="tok-a",
        files=(large_file(f"{BILLING}/app.py"),),
        commits=(
            make_commit(authored_at=utc("2026-10-05T08:55:00"), committed_at=utc("2026-10-05T08:56:00")),
            make_commit(authored_at=utc("2026-10-05T08:55:00"), committed_at=utc("2026-10-05T13:00:00")),
        ),
        reviews=(make_review("tok-b", utc("2026-10-05T13:01:00")),),
        inline_comments=(
            ()
            if comment_at is None
            else (make_comment("tok-b", comment_at),)
        ),
    )


def test_fixture_a_pure_rebase_is_not_a_fast_approval():
    result = assess_pull_request(rebased_pr(), POLICY)
    assert result.latency_min == 241.0
    assert result.is_fast_uncommented is False
    assert result.is_zero_comment is True


def test_fixture_a_rebase_is_not_review_rework_even_with_an_earlier_comment():
    result = assess_pull_request(rebased_pr(comment_at=utc("2026-10-05T11:00:00")), POLICY)
    assert result.latency_min == 241.0
    assert result.is_fast_uncommented is False
    assert result.is_zero_comment is False
    assert result.has_post_review_commit is False


def test_fixture_a_through_the_full_pipeline():
    prs = [
        rebased_pr(),
        rebased_pr(comment_at=utc("2026-10-05T11:00:00")),
        rebased_pr(comment_at=utc("2026-10-05T11:00:00")),
    ]
    # three distinct humans: author, reviewer and a third commenter
    prs = [
        dataclasses.replace(pr, files=(large_file(f"{BILLING}/rebased-{index}.py"),))
        for index, pr in enumerate(prs)
    ]
    third = dataclasses.replace(
        prs[2],
        files=(large_file(f"{BILLING}/third-app.py"),),
        inline_comments=(make_comment("tok-c", utc("2026-10-05T10:00:00")),),
    )
    report = reports([prs[0], prs[1], third])[BILLING]
    assert report.status == "REPORTED"
    assert report.fast_uncommented_approval_rate == 0.0
    assert report.median_last_push_to_approval_min == 241.0
    assert report.zero_comment_approval_rate == 0.333
    assert report.post_first_review_commit_ratio == 0.0


# --- Fixture B: Friday commit, Monday open, cold rubber stamp ----------------


def monday_rubber_stamp(author: str = "tok-a") -> PullRequestRecord:
    return make_pr(
        created_at=utc("2026-10-05T09:00:00"),
        merged_at=utc("2026-10-05T09:05:00"),
        author_token=author,
        files=(large_file(f"{BILLING}/{author}-app.py"),),
        commits=(make_commit(authored_at=utc("2026-10-02T17:00:00")),),
        reviews=(make_review("tok-b", utc("2026-10-05T09:01:00")),),
    )


def test_fixture_b_counts_readiness_from_the_pull_request_not_friday():
    result = assess_pull_request(monday_rubber_stamp(), POLICY)
    assert result.latency_min == 1.0
    assert result.is_fast_uncommented is True
    assert result.is_zero_comment is True


def test_fixture_b_through_the_full_pipeline():
    report = reports(
        [
            monday_rubber_stamp("tok-a"),
            monday_rubber_stamp("tok-c"),
            monday_rubber_stamp("tok-d"),
        ]
    )[BILLING]
    assert report.status == "REPORTED"
    assert report.fast_uncommented_approval_rate == 1.0
    assert report.median_last_push_to_approval_min == 1.0
    assert report.risk_flag == "HIGH_REVIEW_COMPRESSION"


def test_a_commit_after_opening_is_measured_from_its_own_author_date():
    pr = make_pr(
        created_at=utc("2026-10-05T09:00:00"),
        merged_at=utc("2026-10-05T11:00:00"),
        author_token="tok-a",
        files=(large_file(f"{BILLING}/app.py"),),
        commits=(
            make_commit(authored_at=utc("2026-10-05T08:00:00")),
            make_commit(authored_at=utc("2026-10-05T10:30:00")),
        ),
        reviews=(make_review("tok-b", utc("2026-10-05T10:45:00")),),
    )
    result = assess_pull_request(pr, POLICY)
    assert result.latency_min == 15.0
    assert result.is_fast_uncommented is False


def test_clock_skew_within_one_minute_does_not_count_as_pre_approval_commit():
    pr = make_pr(
        created_at=utc("2026-10-05T09:00:00"),
        merged_at=utc("2026-10-05T09:10:00"),
        author_token="tok-a",
        files=(large_file(f"{BILLING}/app.py"),),
        commits=(
            make_commit(authored_at=utc("2026-10-05T09:00:00")),
            # authored earlier, but its committer date lands 30 s after the approval
            make_commit(
                authored_at=utc("2026-10-05T09:02:00"), committed_at=utc("2026-10-05T09:03:30")
            ),
        ),
        reviews=(make_review("tok-b", utc("2026-10-05T09:03:00")),),
    )
    assert assess_pull_request(pr, POLICY).latency_min == 1.0


def test_negative_latency_is_clamped_to_zero():
    pr = make_pr(
        created_at=utc("2026-10-05T09:00:00"),
        merged_at=utc("2026-10-05T09:10:00"),
        author_token="tok-a",
        files=(large_file(f"{BILLING}/app.py"),),
        commits=(
            # committed within the skew window, but only authored after the approval
            make_commit(
                authored_at=utc("2026-10-05T09:05:00"), committed_at=utc("2026-10-05T09:03:30")
            ),
        ),
        reviews=(make_review("tok-b", utc("2026-10-05T09:03:00")),),
    )
    assert assess_pull_request(pr, POLICY).latency_min == 0.0


def test_no_commit_before_the_approval_leaves_latency_undefined():
    pr = make_pr(
        created_at=utc("2026-10-05T09:00:00"),
        merged_at=utc("2026-10-05T09:10:00"),
        author_token="tok-a",
        files=(large_file(f"{BILLING}/app.py"),),
        commits=(make_commit(authored_at=utc("2026-10-05T09:20:00")),),
        reviews=(make_review("tok-b", utc("2026-10-05T09:03:00")),),
    )
    result = assess_pull_request(pr, POLICY)
    assert result.latency_min is None
    assert result.is_fast_uncommented is False


# --- Copies of one change and deletion-dominated changes -------------------


def ported_pr(
    created_at: datetime,
    author: str,
    path: str = "",
    files: tuple | None = None,
    reviews: tuple = (),
) -> PullRequestRecord:
    merged_at = created_at + timedelta(hours=2)
    return large_pr(
        author=author,
        created_at=created_at,
        merged_at=merged_at,
        files=files or (large_file(path),),
        reviews=reviews,
    )


def test_exact_copies_fold_across_authors_and_keep_the_earliest_review_evidence():
    copied_files = (large_file(f"{BILLING}/ported.py"),)
    # The earlier copy has no approval; a later uncommented approval must not
    # turn this one logical change into a zero-comment approval.
    prs = [
        ported_pr(NOW - timedelta(days=10), "tok-a", files=copied_files),
        ported_pr(NOW - timedelta(days=9), "tok-c", files=copied_files),
        ported_pr(NOW - timedelta(days=5), "tok-d", path=f"{BILLING}/first.py"),
        ported_pr(NOW - timedelta(days=4), "tok-e", path=f"{BILLING}/second.py"),
    ]
    prs[1:] = [
        dataclasses.replace(pr, reviews=(make_review("tok-b", pr.created_at + timedelta(minutes=30)),))
        for pr in prs[1:]
    ]
    report = reports(prs)[BILLING]
    assert report.status == "REPORTED"
    assert report.large_critical_path_pr_count == 3
    assert report.folded_duplicate_pr_count == 1
    assert report.zero_comment_approval_rate == pytest.approx(0.667)
    assert reports(list(reversed(prs)))[BILLING] == report


def test_same_author_nested_change_sets_fold_despite_branch_specific_differences():
    shared = large_file(f"{BILLING}/shared.py")
    extra = large_file(f"{BILLING}/extra.py", 100)
    nested = (
        (shared,),
        (shared, extra),
        (shared, extra, large_file(f"{BILLING}/branch-only.py", 100)),
    )
    prs = [
        ported_pr(NOW - timedelta(days=20 - index), "tok-a", files=files)
        for index, files in enumerate(nested)
    ]
    prs += [
        ported_pr(NOW - timedelta(days=5), "tok-a", path=f"{BILLING}/first.py"),
        ported_pr(NOW - timedelta(days=4), "tok-a", path=f"{BILLING}/second.py"),
    ]
    prs = [
        dataclasses.replace(
            pr,
            reviews=(make_review("tok-b", pr.created_at + timedelta(minutes=30)),),
            inline_comments=(make_comment("tok-c", pr.created_at + timedelta(minutes=20)),),
        )
        for pr in prs
    ]
    report = reports(prs)[BILLING]
    assert report.status == "REPORTED"
    assert report.large_critical_path_pr_count == 3
    assert report.folded_duplicate_pr_count == 2


def test_same_paths_and_different_authors_do_not_fold_without_exact_statistics():
    files = (
        make_file(f"{BILLING}/same.py", 100, 200),
        make_file(f"{BILLING}/same.py", 200, 100),
        make_file(f"{BILLING}/same.py", 150, 150),
    )
    prs = [
        large_pr(author=author, files=(file,))
        for author, file in zip(("tok-a", "tok-c", "tok-d"), files)
    ]
    report = reports(prs)[BILLING]
    assert report.status == "REPORTED"
    assert report.large_critical_path_pr_count == 3
    assert report.folded_duplicate_pr_count == 0


def test_suppressed_modules_do_not_publish_how_many_copies_were_folded():
    copied_files = (large_file(f"{BILLING}/migration.py"),)
    prs = [
        ported_pr(NOW - timedelta(days=10 - index), author, files=copied_files)
        for index, author in enumerate(("tok-a", "tok-c", "tok-d"))
    ]
    report = reports(prs)[BILLING]
    assert report.status == "SUPPRESSED_LOW_SAMPLE"
    assert only_module_and_status(report) == with_basis("SUPPRESSED_LOW_SAMPLE")


# --- Dual suppression --------------------------------------------------------


def only_module_and_status(report: ModuleReport) -> dict:
    return {k: v for k, v in dataclasses.asdict(report).items() if v is not None}


def with_basis(status: str) -> dict:
    return {"module_path": BILLING, "status": status, "basis": "COGNITIVE_MD"}


def test_k_below_three_suppresses_even_with_a_large_sample():
    """k=2, N=5: two people can be re-identified from a small group, so nothing is published."""
    prs = [
        large_pr(
            author="tok-a",
            merged_at=NOW - timedelta(days=day),
            reviews=(make_review("tok-b", NOW - timedelta(days=day, minutes=5)),),
        )
        for day in range(1, 6)
    ]
    report = reports(prs)[BILLING]
    assert report.status == "SUPPRESSED_K_ANONYMITY"
    assert only_module_and_status(report) == with_basis("SUPPRESSED_K_ANONYMITY")


def test_n_below_three_suppresses_even_with_many_contributors():
    """k=4, N=2: two large pull requests are a sample of two, so nothing is published."""
    prs = [
        large_pr(
            author="tok-a",
            merged_at=NOW - timedelta(days=1),
            reviews=(make_review("tok-b", NOW - timedelta(days=1, minutes=-30)),),
            inline_comments=(make_comment("tok-c", NOW - timedelta(days=1, minutes=-20)),),
        ),
        large_pr(
            author="tok-d",
            merged_at=NOW - timedelta(days=2),
            reviews=(make_review("tok-b", NOW - timedelta(days=2, minutes=-30)),),
            inline_comments=(make_comment("tok-c", NOW - timedelta(days=2, minutes=-20)),),
        ),
    ]
    report = reports(prs)[BILLING]
    assert report.status == "SUPPRESSED_LOW_SAMPLE"
    assert only_module_and_status(report) == with_basis("SUPPRESSED_LOW_SAMPLE")


@pytest.mark.parametrize(
    "additions, deletions, expected",
    [
        (0, 200, False),  # deletion only
        (1, 199, False),  # a mechanical one-line edit in a removal
        (2, 200, False),  # exactly one added line per 100 deleted lines
        (2, 199, True),  # just above the deletion-dominated boundary
        (0, 0, False),  # not large
    ],
)
def test_deletion_dominated_changes_are_not_large(additions, deletions, expected):
    from firmsafe.metrics import _is_large

    files = (make_file(f"{BILLING}/gateway.py", additions, deletions),)
    assert _is_large(files, POLICY) is expected


def test_deletion_dominated_pull_requests_do_not_reach_the_sample():
    prs = [
        large_pr(
            author=author,
            files=(make_file(f"{BILLING}/gateway-{index}.py", additions=1, deletions=1000),),
        )
        for index, author in enumerate(("tok-a", "tok-c", "tok-d"))
    ]
    report = reports(prs)[BILLING]
    assert report.status == "SUPPRESSED_LOW_SAMPLE"
    assert only_module_and_status(report) == with_basis("SUPPRESSED_LOW_SAMPLE")


def test_small_pull_requests_do_not_count_toward_n():
    prs = [
        large_pr(author="tok-a", files=(make_file(f"{BILLING}/app.py", 50, 50),)),
        large_pr(author="tok-b", files=(make_file(f"{BILLING}/app.py", 199, 0),)),
        large_pr(author="tok-c"),
    ]
    report = reports(prs)[BILLING]
    assert report.status == "SUPPRESSED_LOW_SAMPLE"


def test_k_is_checked_before_n():
    report = reports([large_pr(author="tok-a")])[BILLING]
    assert report.status == "SUPPRESSED_K_ANONYMITY"


def test_contributor_window_is_wider_than_the_metrics_window():
    """A pull request older than 90 days adds a contributor but not a sample."""
    prs = [
        large_pr(author="tok-a", reviews=(make_review("tok-b", NOW - timedelta(minutes=59)),)),
        large_pr(author="tok-b", reviews=(make_review("tok-a", NOW - timedelta(minutes=59)),)),
        # merged 120 days ago: outside the metrics window, inside the 180-day window
        large_pr(
            author="tok-z",
            created_at=NOW - timedelta(days=120, hours=2),
            merged_at=NOW - timedelta(days=120),
        ),
    ]
    result = reports(prs)[BILLING]
    assert result.status == "SUPPRESSED_LOW_SAMPLE"

    prs[2] = large_pr(
        author="tok-z",
        created_at=NOW - timedelta(days=120, hours=2),
        merged_at=NOW - timedelta(days=120),
    )
    prs.append(
        large_pr(
            author="tok-z",
            files=(large_file(f"{BILLING}/new-app.py"),),
            merged_at=NOW - timedelta(days=3),
        )
    )
    reported = reports(prs)[BILLING]
    assert reported.status == "REPORTED"
    assert reported.large_critical_path_pr_count == 3


def test_prs_outside_the_contributor_window_are_ignored():
    old = large_pr(
        author="tok-old",
        created_at=NOW - timedelta(days=200),
        merged_at=NOW - timedelta(days=181),
    )
    assert reports([old]) == {}


def test_bots_never_count_as_contributors_or_samples():
    prs = [
        large_pr(
            author="tok-a",
            reviews=(
                make_review("tok-b", NOW - timedelta(minutes=30)),
                make_review("tok-bot", NOW - timedelta(minutes=20), is_bot=True),
            ),
            inline_comments=(make_comment("tok-bot2", NOW - timedelta(minutes=10), is_bot=True),),
        ),
        large_pr(author="tok-bot3", is_bot_author=True),
        large_pr(author="tok-bot3", is_bot_author=True),
        large_pr(author="tok-bot3", is_bot_author=True),
    ]
    report = reports(prs)[BILLING]
    assert report.status == "SUPPRESSED_K_ANONYMITY"


def test_reported_module_carries_every_metric():
    prs = [
        large_pr(
            author=author,
            merged_at=NOW - timedelta(days=index + 1),
            reviews=(make_review("tok-b", NOW - timedelta(days=index + 1) - timedelta(minutes=30)),),
            inline_comments=(
                make_comment("tok-b", NOW - timedelta(days=index + 1) - timedelta(minutes=40)),
            ),
        )
        for index, author in enumerate(("tok-a", "tok-c", "tok-d"))
    ]
    report = reports(prs)[BILLING]
    assert report == ModuleReport(
        module_path=BILLING,
        status="REPORTED",
        large_critical_path_pr_count=3,
        folded_duplicate_pr_count=0,
        zero_comment_approval_rate=0.0,
        fast_uncommented_approval_rate=0.0,
        median_last_push_to_approval_min=90.0,
        post_first_review_commit_ratio=0.0,
        risk_flag="HIGH_REVIEW_COMPRESSION",
        basis="COGNITIVE_MD",
    )


def test_zero_approval_median_is_none():
    prs = [
        large_pr(
            author=author,
            merged_at=NOW - timedelta(days=index + 1),
            inline_comments=(make_comment("tok-b", NOW - timedelta(days=index + 1, minutes=-30)),),
        )
        for index, author in enumerate(("tok-a", "tok-c", "tok-d"))
    ]
    report = reports(prs)[BILLING]
    assert report.status == "REPORTED"
    assert report.median_last_push_to_approval_min is None
    assert report.zero_comment_approval_rate == 0.0
    assert report.fast_uncommented_approval_rate == 0.0
    assert report.large_critical_path_pr_count == 3


def test_pr_without_human_approval_is_not_a_zero_comment_approval():
    pr = large_pr(
        reviews=(make_review("tok-b", NOW, state="COMMENTED"),),
        inline_comments=(),
    )
    assert assess_pull_request(pr, POLICY).is_zero_comment is False
    pr = large_pr(reviews=(make_review("tok-a", NOW),))  # self-approval
    assert assess_pull_request(pr, POLICY).is_zero_comment is False
    pr = large_pr(reviews=(make_review("tok-b", NOW, is_bot=True),))
    assert assess_pull_request(pr, POLICY).is_zero_comment is False
    pr = large_pr(reviews=(make_review("tok-b", NOW + timedelta(hours=1)),))  # after merge
    assert assess_pull_request(pr, POLICY).is_zero_comment is False


def test_author_and_bot_reviews_do_not_count_as_substantive_feedback():
    pr = large_pr(
        reviews=(make_review("tok-a", NOW, state="CHANGES_REQUESTED"),),
        inline_comments=(make_comment("tok-bot", NOW, is_bot=True),),
    )
    assert assess_pull_request(pr, POLICY).is_zero_comment is False  # no approval at all
    pr = large_pr(
        merged_at=utc("2026-10-05T11:00:00"),
        created_at=utc("2026-10-05T10:00:00"),
        reviews=(
            make_review("tok-a", utc("2026-10-05T10:40:00"), state="CHANGES_REQUESTED"),
            make_review("tok-b", utc("2026-10-05T10:50:00")),
        ),
        inline_comments=(make_comment("tok-bot", utc("2026-10-05T10:45:00"), is_bot=True),),
        commits=(make_commit(authored_at=utc("2026-10-05T10:10:00")),),
    )
    result = assess_pull_request(pr, POLICY)
    assert result.is_zero_comment is True
    assert result.has_post_review_commit is False


# --- Comments in the pull request conversation --------------------------------


def approved_without_inline_comments() -> PullRequestRecord:
    """A large pull request with one approval from another person and no inline comment."""
    return large_pr(
        merged_at=utc("2026-10-05T11:00:00"),
        created_at=utc("2026-10-05T10:00:00"),
        reviews=(make_review("tok-b", utc("2026-10-05T10:50:00")),),
        commits=(make_commit(authored_at=utc("2026-10-05T10:10:00")),),
    )


def test_a_comment_in_the_conversation_counts_as_feedback():
    bare = approved_without_inline_comments()
    result = assess_pull_request(bare, POLICY)
    assert result.is_zero_comment is True
    with_comment = dataclasses.replace(
        bare, conversation_comments=(make_comment("tok-c", utc("2026-10-05T10:20:00")),)
    )
    result = assess_pull_request(with_comment, POLICY)
    assert result.is_zero_comment is False and result.is_fast_uncommented is False
    assert result.latency_min == 40.0  # the approval itself is still measured


def test_comments_by_the_author_or_a_bot_in_the_conversation_do_not_count():
    bare = approved_without_inline_comments()
    own = dataclasses.replace(
        bare, conversation_comments=(make_comment("tok-a", utc("2026-10-05T10:20:00")),)
    )
    bot = dataclasses.replace(
        bare, conversation_comments=(make_comment("tok-bot", utc("2026-10-05T10:20:00"), is_bot=True),)
    )
    both = dataclasses.replace(
        bare,
        conversation_comments=(
            make_comment("tok-a", utc("2026-10-05T10:20:00")),
            make_comment("tok-bot", utc("2026-10-05T10:21:00"), is_bot=True),
        ),
    )
    for pr in (own, bot, both):
        assert assess_pull_request(pr, POLICY).is_zero_comment is True


def test_a_commit_after_a_conversation_comment_is_review_rework():
    pr = make_pr(
        created_at=utc("2026-10-05T09:00:00"),
        merged_at=utc("2026-10-05T12:00:00"),
        author_token="tok-a",
        files=(large_file(f"{BILLING}/app.py"),),
        commits=(
            make_commit(authored_at=utc("2026-10-05T09:30:00")),
            make_commit(authored_at=utc("2026-10-05T10:30:00")),
        ),
        reviews=(make_review("tok-b", utc("2026-10-05T11:00:00")),),
        conversation_comments=(make_comment("tok-c", utc("2026-10-05T10:00:00")),),
    )
    assert assess_pull_request(pr, POLICY).has_post_review_commit is True
    # A comment in the conversation after the last ordinary commit is not rework.
    late = dataclasses.replace(
        pr, conversation_comments=(make_comment("tok-c", utc("2026-10-05T10:45:00")),)
    )
    assert assess_pull_request(late, POLICY).has_post_review_commit is False


def test_conversation_comments_change_the_rate_of_a_module():
    def three(conversation: bool) -> list[PullRequestRecord]:
        prs = []
        for index, author in enumerate(("tok-a", "tok-c", "tok-d")):
            pr = approved_without_inline_comments()
            pr = dataclasses.replace(pr, author_token=author, files=(large_file(f"{BILLING}/{index}.py"),))
            if conversation:
                pr = dataclasses.replace(
                    pr, conversation_comments=(make_comment(f"tok-r{index}", utc("2026-10-05T10:20:00")),)
                )
            prs.append(pr)
        return prs

    without = reports(three(conversation=False))[BILLING]
    with_ = reports(three(conversation=True))[BILLING]
    assert without.zero_comment_approval_rate == 1.0 and without.risk_flag == "HIGH_REVIEW_COMPRESSION"
    assert with_.zero_comment_approval_rate == 0.0
    assert with_.post_first_review_commit_ratio == 0.0  # the comments came after the only commit


def test_people_who_only_comment_in_the_conversation_count_as_contributors():
    prs = []
    for index in range(3):
        pr = dataclasses.replace(
            approved_without_inline_comments(),
            files=(large_file(f"{BILLING}/{index}.py"),),
        )
        prs.append(pr)
    # One author and one reviewer: fewer than three people, so the module is suppressed.
    assert reports(prs)[BILLING].status == "SUPPRESSED_K_ANONYMITY"
    commented = [
        dataclasses.replace(pr, conversation_comments=(make_comment(f"tok-c{index}", utc("2026-10-05T10:20:00")),))
        for index, pr in enumerate(prs)
    ]
    assert reports(commented)[BILLING].status == "REPORTED"


def test_a_record_must_state_its_conversation_comments():
    fields = {field.name for field in dataclasses.fields(PullRequestRecord)}
    assert "conversation_comments" in fields
    with pytest.raises(TypeError):
        large_pr().__class__(  # every other field given, the conversation left out
            **{
                field.name: getattr(large_pr(), field.name)
                for field in dataclasses.fields(PullRequestRecord)
                if field.name != "conversation_comments"
            }
        )
    with pytest.raises(ValueError, match="conversation_comments must be a tuple"):
        dataclasses.replace(large_pr(), conversation_comments=[])


def test_paired_pull_requests_are_exempt():
    pr = monday_rubber_stamp()
    bare = assess_pull_request(pr, POLICY)
    labelled = assess_pull_request(
        dataclasses.replace(pr, labels=("paired",)), POLICY
    )
    assert bare.is_zero_comment is True and bare.is_fast_uncommented is True
    assert labelled.is_zero_comment is False and labelled.is_fast_uncommented is False
    assert labelled.latency_min == 1.0  # latency is still measured


def test_post_review_commit_needs_author_date_after_first_feedback():
    feedback = (make_comment("tok-b", utc("2026-10-05T10:00:00")),)
    pr = make_pr(
        created_at=utc("2026-10-05T09:00:00"),
        merged_at=utc("2026-10-05T12:00:00"),
        author_token="tok-a",
        files=(large_file(f"{BILLING}/app.py"),),
        commits=(
            make_commit(authored_at=utc("2026-10-05T09:30:00")),
            make_commit(authored_at=utc("2026-10-05T10:30:00"), is_merge_commit=True),
        ),
        reviews=(make_review("tok-b", utc("2026-10-05T11:00:00")),),
        inline_comments=feedback,
    )
    # Only a merge commit is newer than the feedback: not review rework.
    assert assess_pull_request(pr, POLICY).has_post_review_commit is False

    with_fix = dataclasses.replace(
        pr,
        commits=pr.commits
        + (make_commit(authored_at=utc("2026-10-05T10:30:00"), committed_at=utc("2026-10-05T10:31:00")),),
    )
    assert assess_pull_request(with_fix, POLICY).has_post_review_commit is True


def test_post_review_commit_ratio_counts_prs_without_feedback_as_zero():
    prs = [
        large_pr(
            author=author,
            merged_at=NOW - timedelta(days=index + 1),
            reviews=(make_review("tok-b", NOW - timedelta(days=index + 1) - timedelta(minutes=30)),),
            inline_comments=(
                make_comment("tok-b", NOW - timedelta(days=index + 1) - timedelta(minutes=40)),
            ),
        )
        for index, author in enumerate(("tok-a", "tok-c"))
    ]
    third = NOW - timedelta(days=3)
    prs.append(
        large_pr(
            author="tok-d",
            merged_at=third,
            reviews=(make_review("tok-b", third - timedelta(minutes=30)),),
        )
    )
    report = reports(prs)[BILLING]
    assert report.post_first_review_commit_ratio == 0.0
    assert report.zero_comment_approval_rate == 0.333
    assert report.risk_flag == "HIGH_REVIEW_COMPRESSION"


def test_one_pull_request_counts_in_each_module_it_touches():
    split = make_pr(
        created_at=NOW - timedelta(hours=2),
        merged_at=NOW - timedelta(hours=1),
        author_token="tok-a",
        files=(
            make_file(f"{BILLING}/app.py", additions=150, deletions=0),
            make_file(f"{AUTH}/login.py", additions=150, deletions=0),
        ),
        reviews=(make_review("tok-b", NOW - timedelta(minutes=30)),),
    )
    prs = [split] + [
        large_pr(author=f"tok-{name}", merged_at=NOW - timedelta(days=2 + index))
        for index, name in enumerate(("c", "d"))
    ]
    # 300 lines in total, but only 150 per module: not large in either module.
    result = reports(prs)
    assert result[BILLING].status == "SUPPRESSED_LOW_SAMPLE"
    # Only the split pull request touches auth, so two people know about it: k wins first.
    assert result[AUTH].status == "SUPPRESSED_K_ANONYMITY"
    assert result[BILLING].large_critical_path_pr_count is None


def test_excluded_files_do_not_add_lines_to_a_module():
    pr = large_pr(
        files=(large_file(f"{BILLING}/app.py", loc=100), large_file(f"{BILLING}/yarn.lock", loc=5000)),
    )
    prs = [pr, large_pr(author="tok-c"), large_pr(author="tok-d")]
    result = reports(prs)[BILLING]
    assert result.status == "SUPPRESSED_LOW_SAMPLE"
    assert result.large_critical_path_pr_count is None


def test_heuristic_mode_buckets_the_keyword_directory():
    prs = [
        large_pr(
            author=author,
            files=(large_file(f"services/billing/{author}/charge.py"),),
            reviews=(make_review("tok-b", NOW - timedelta(minutes=30)),),
            inline_comments=(make_comment("tok-b", NOW - timedelta(minutes=20)),),
        )
        for author in ("tok-a", "tok-c", "tok-d")
    ]
    result = reports(prs, heuristic_policy())
    assert list(result) == ["services/billing"]
    assert result["services/billing"].status == "REPORTED"
    assert result["services/billing"].basis == "KEYWORD"


def test_reports_are_sorted_by_module_path():
    prs = [
        large_pr(author="tok-a", files=(large_file(f"{AUTH}/login.py"),)),
        large_pr(author="tok-b", files=(large_file(f"{BILLING}/app.py"),)),
    ]
    assert [r.module_path for r in compute_module_reports(prs, POLICY, METRICS_CUTOFF, PRIVACY_CUTOFF)] == [
        "services/auth",
        "services/billing",
    ]


@pytest.mark.parametrize(
    "zero,fast,post,expected",
    [
        (0.0, 0.0, 1.0, "HEALTHY_OVERSIGHT"),
        (0.199, 0.0, 0.30, "HEALTHY_OVERSIGHT"),
        (0.2, 0.0, 0.30, "MODERATE_REVIEW_COMPRESSION"),
        (0.0, 0.0, 0.299, "MODERATE_REVIEW_COMPRESSION"),
        (0.349, 0.199, 0.30, "MODERATE_REVIEW_COMPRESSION"),
        (0.35, 0.0, 1.0, "HIGH_REVIEW_COMPRESSION"),
        (0.0, 0.20, 1.0, "HIGH_REVIEW_COMPRESSION"),
        (0.0, 0.0, 0.149, "HIGH_REVIEW_COMPRESSION"),
    ],
)
def test_risk_flag_thresholds(zero, fast, post, expected):
    assert risk_flag_for(zero, fast, post) == expected


def test_rates_are_rounded_to_three_decimals_and_median_to_one():
    prs = [
        large_pr(
            author=author,
            merged_at=NOW - timedelta(days=1),
            reviews=(make_review("tok-b", NOW - timedelta(days=1) - timedelta(minutes=30)),),
            inline_comments=(make_comment("tok-b", NOW - timedelta(days=1) - timedelta(minutes=10)),),
        )
        for author in ("tok-a", "tok-c")
    ]
    prs.append(monday_rubber_stamp("tok-d"))
    prs.append(monday_rubber_stamp("tok-e"))
    report = reports(prs)[BILLING]
    assert report.zero_comment_approval_rate == 0.5
    assert report.fast_uncommented_approval_rate == 0.5
    # median of [90.0, 90.0, 1.0, 1.0]
    assert report.median_last_push_to_approval_min == 45.5


def test_every_module_states_the_basis_that_found_it():
    prs = [large_pr(author="tok-a"), large_pr(author="tok-c")]
    suppressed = compute_module_reports(prs, POLICY, METRICS_CUTOFF, PRIVACY_CUTOFF)[0]
    assert suppressed.basis == "COGNITIVE_MD"
    prs = [
        large_pr(
            author=author,
            reviews=(make_review("tok-b", NOW - timedelta(days=index + 1) - timedelta(minutes=30)),),
            inline_comments=(make_comment("tok-b", NOW - timedelta(days=index + 1) - timedelta(minutes=20)),),
        )
        for index, author in enumerate(("tok-a", "tok-c", "tok-d"))
    ]
    reported = compute_module_reports(prs, POLICY, METRICS_CUTOFF, PRIVACY_CUTOFF)[0]
    assert (reported.status, reported.basis) == ("REPORTED", "COGNITIVE_MD")


def test_best_founded_basis_wins_when_two_rules_share_a_module():
    from dataclasses import replace

    # Two different rules feed one module: a root Dockerfile declared in CODEOWNERS,
    # and any root file under the file-tree rule for the repository root.
    rules = (
        make_critical_path_rule("Dockerfile", BASIS_CODEOWNERS),
        make_critical_path_rule("*", BASIS_FILE_TREE),
        make_critical_path_rule("services/billing/**", "KEYWORD"),
    )
    mixed = replace(heuristic_policy(), critical_path_rules=rules)
    assert assign_module("README.md", rules) == "_root" and assign_module("Dockerfile", rules) == "_root"
    docker = make_pr(
        created_at=NOW - timedelta(hours=2),
        merged_at=NOW - timedelta(hours=1),
        author_token="tok-a",
        files=(large_file("Dockerfile"),),
    )
    readme = make_pr(
        created_at=NOW - timedelta(hours=4),
        merged_at=NOW - timedelta(hours=3),
        author_token="tok-c",
        files=(large_file("README.md"),),
    )
    billing = large_pr(author="tok-d", files=(large_file("services/billing/app.py"),))
    reports_list = {
        r.module_path: r for r in compute_module_reports([docker, readme, billing], mixed, METRICS_CUTOFF, PRIVACY_CUTOFF)
    }
    assert reports_list["_root"].basis == "CODEOWNERS"  # both bases found it; the declared one is named
    assert reports_list["services/billing"].basis == "KEYWORD"
    keyword_only = replace(mixed, critical_path_rules=(rules[1], rules[2]))
    assert group_files_with_basis((make_file("README.md"),), keyword_only) == {"_root": ((make_file("README.md"),), "FILE_TREE")}


def test_module_report_refuses_to_leak_numbers_on_suppressed_modules():
    with pytest.raises(ValueError):
        ModuleReport(
            module_path=BILLING,
            status="SUPPRESSED_LOW_SAMPLE",
            basis="COGNITIVE_MD",
            large_critical_path_pr_count=2,
        )
    with pytest.raises(ValueError):
        ModuleReport(
            module_path=BILLING,
            status="SUPPRESSED_K_ANONYMITY",
            basis="COGNITIVE_MD",
            risk_flag="HEALTHY_OVERSIGHT",
        )
    with pytest.raises(ValueError):
        ModuleReport(
            module_path=BILLING, status="SUPPRESSED_LOW_SAMPLE", basis="COGNITIVE_MD", fast_uncommented_approval_rate=0.5
        )
    with pytest.raises(ValueError):
        ModuleReport(module_path=BILLING, status="REPORTED", basis="COGNITIVE_MD")
    with pytest.raises(ValueError):
        ModuleReport(module_path=BILLING, status="SUPPRESSED_LOW_SAMPLE", basis="A_GUESS")
    with pytest.raises(ValueError):
        ModuleReport(module_path=BILLING, status="SUPPRESSED_LOW_SAMPLE")


def test_naive_timestamps_are_rejected():
    from datetime import datetime as DateTime

    naive = DateTime(2026, 10, 5, 9, 0)
    with pytest.raises(ValueError):
        make_pr(created_at=naive, merged_at=naive)
    with pytest.raises(ValueError):
        make_review("tok-b", naive)
    with pytest.raises(ValueError):
        make_commit(naive)
    with pytest.raises(ValueError):
        make_comment("tok-b", naive)


def test_no_critical_path_pull_requests_gives_no_modules():
    pr = make_pr(
        created_at=NOW,
        merged_at=NOW,
        files=(make_file("docs/readme.md", additions=9999, deletions=0),),
    )
    assert compute_module_reports([pr], POLICY, METRICS_CUTOFF, PRIVACY_CUTOFF) == []


def test_policy_below_floors_is_rejected():
    with pytest.raises(PolicyConfigError):
        policy_from_mapping(
            {
                "spec_version": "0.1",
                "policy_owner": "team",
                "privacy": {"min_distinct_contributors_k": 2},
                "critical_paths": ["a/**"],
            }
        )
