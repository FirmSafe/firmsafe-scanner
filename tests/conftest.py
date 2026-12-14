"""Shared fixtures: network is blocked for every test, plus synthetic pull request builders.

Every timestamp built here is an explicit UTC value. Nothing in this file
touches the network or a real GitHub account.
"""

from __future__ import annotations

import socket
from datetime import datetime, timezone

import pytest

from firmsafe.models import (
    CommentEvent,
    CommitEvent,
    FileStat,
    PullRequestRecord,
    ReviewEvent,
)


@pytest.fixture(autouse=True)
def block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test may open a socket connection."""

    def _blocked(*args: object, **kwargs: object) -> None:
        raise RuntimeError("Network access is blocked during tests")

    def _blocked_connect(self: socket.socket, *args: object, **kwargs: object) -> None:
        raise RuntimeError("Network access is blocked during tests")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)
    monkeypatch.setattr(socket.socket, "connect", _blocked_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked_connect)
    monkeypatch.setattr(socket.socket, "sendto", _blocked_connect)


def utc(value: str) -> datetime:
    """Build an aware UTC datetime from 'YYYY-MM-DDTHH:MM[:SS]'."""
    return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)


def make_file(
    filename: str, additions: int = 60, deletions: int = 60, status: str = "modified"
) -> FileStat:
    return FileStat(filename=filename, additions=additions, deletions=deletions, status=status)


def make_commit(
    authored_at: datetime,
    committed_at: datetime | None = None,
    is_merge_commit: bool = False,
    has_human_coauthor_trailer: bool = False,
) -> CommitEvent:
    return CommitEvent(
        authored_at=authored_at,
        committed_at=committed_at or authored_at,
        is_merge_commit=is_merge_commit,
        has_human_coauthor_trailer=has_human_coauthor_trailer,
    )


def make_review(
    reviewer_token: str,
    submitted_at: datetime,
    state: str = "APPROVED",
    is_substantive_body: bool = False,
    is_bot: bool = False,
) -> ReviewEvent:
    return ReviewEvent(
        reviewer_token=reviewer_token,
        state=state,
        submitted_at=submitted_at,
        is_substantive_body=is_substantive_body,
        is_bot=is_bot,
    )


def make_comment(
    author_token: str, created_at: datetime, is_bot: bool = False
) -> CommentEvent:
    return CommentEvent(author_token=author_token, created_at=created_at, is_bot=is_bot)


def make_pr(
    created_at: datetime,
    merged_at: datetime,
    author_token: str = "tok-author",
    is_bot_author: bool = False,
    labels: tuple[str, ...] = (),
    files: tuple[FileStat, ...] = (),
    reviews: tuple[ReviewEvent, ...] = (),
    inline_comments: tuple[CommentEvent, ...] = (),
    commits: tuple[CommitEvent, ...] = (),
    conversation_comments: tuple[CommentEvent, ...] = (),
) -> PullRequestRecord:
    """Build one merged pull request. Tokens stand in for pseudonymized logins."""
    return PullRequestRecord(
        created_at=created_at,
        merged_at=merged_at,
        author_token=author_token,
        is_bot_author=is_bot_author,
        labels=labels,
        files=files,
        reviews=reviews,
        inline_comments=inline_comments,
        commits=commits,
        conversation_comments=conversation_comments,
    )
