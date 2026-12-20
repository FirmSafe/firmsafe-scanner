"""Checkpoint file for resumable scans (exit code 4 retry).

A checkpoint holds only scan parameters, the position to resume from, the
checkpoint-scoped pseudonymization key needed to keep partial tokens
consistent, and pseudonymized partial results (tokens, timestamps, labels,
file statistics and review/commit facts). It never holds account logins,
commit hashes, pull request titles, file contents or diffs. It is never an
export and is deleted as soon as the scan completes.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from firmsafe.models import (
    BASIS_BRANCH_RULE,
    BASIS_CODEOWNERS,
    BASIS_FILE_TREE,
    CognitivePolicy,
    CommentEvent,
    CommitEvent,
    ExclusionsConfig,
    FileStat,
    OrgProfile,
    OversightConfig,
    PolicyConfigError,
    PrivacyConfig,
    PullRequestRecord,
    ReviewEvent,
    SafeComplianceConfig,
    ThresholdsConfig,
    CriticalPathRule,
    YoursIPHygieneConfig,
)

# Bases of the critical code paths a heuristic scan finds in the repository itself.
DISCOVERY_BASES = frozenset({BASIS_CODEOWNERS, BASIS_BRANCH_RULE, BASIS_FILE_TREE})
from firmsafe.policy import MAX_POLICY_BYTES, make_critical_path_rule
from firmsafe.privacy import EphemeralPseudonymizer

CHECKPOINT_SCHEMA_VERSION = "0.3.0-checkpoint"
CHECKPOINT_KEYS = frozenset(
    {
        "schema_version",
        "provider",
        "repo_fingerprint",
        "scan_parameters",
        "effective_policy",
        "phase",
        "listing_page",
        "pending",
        "records",
        "analyzed",
        "critical_path_prs",
        "skipped",
        "pseudonymizer_key",
    }
)
MAX_CHECKPOINT_BYTES = 64 * 1024 * 1024
MAX_CHECKPOINT_LISTING_PAGE = 100_000
MAX_CHECKPOINT_COUNT = 100_000_000


@dataclass(frozen=True, slots=True)
class PendingPR:
    number: int
    created_at: datetime
    merged_at: datetime
    author_token: str
    labels: tuple[str, ...]
    in_metrics_window: bool

    def __post_init__(self) -> None:
        if isinstance(self.number, bool) or not isinstance(self.number, int) or self.number < 1:
            raise ValueError("number must be a positive integer")
        for name in ("created_at", "merged_at"):
            value = getattr(self, name)
            if not isinstance(value, datetime) or value.tzinfo is None:
                raise ValueError(f"{name} must be a timezone-aware datetime")
        if not isinstance(self.labels, tuple):
            raise ValueError("labels must be a tuple")


@dataclass(frozen=True, slots=True)
class CheckpointState:
    repo_fingerprint: str
    requested_policy_fingerprint: str
    effective_policy: CognitivePolicy
    scanned_at: datetime
    metrics_cutoff: datetime
    privacy_cutoff: datetime
    phase: str  # "discover" | "listing" | "fetching"
    listing_page: int
    pending: tuple[PendingPR, ...]
    records: tuple[PullRequestRecord, ...]
    analyzed: int
    critical_path_prs: int
    skipped: int
    key: bytes
    provider: str = "github"


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def repo_fingerprint(repo: str) -> str:
    return _sha256_hex("firmsafe-checkpoint-repo:v1:" + repo.strip().lower())


def _policy_mapping(policy: CognitivePolicy) -> dict[str, Any]:
    oversight = policy.oversight
    yours = policy.yours_ip_hygiene
    safe = policy.safe_compliance
    return {
        "spec_version": policy.spec_version,
        "policy_owner": policy.policy_owner,
        "window_days": policy.window_days,
        "policy_mode": policy.policy_mode,
        "privacy": {
            "min_distinct_contributors_k": policy.privacy.min_distinct_contributors_k,
            "min_large_prs_n": policy.privacy.min_large_prs_n,
            "contributor_window_days": policy.privacy.contributor_window_days,
        },
        "thresholds": {
            "large_pr_net_loc": policy.thresholds.large_pr_net_loc,
            "fast_approval_minutes": policy.thresholds.fast_approval_minutes,
        },
        "critical_path_rules": [
            {
                "raw_pattern": rule.raw_pattern,
                "basis": rule.basis,
                "ignore_case": rule.ignore_case,
            }
            for rule in policy.critical_path_rules
        ],
        "exclusions": {
            "bot_authors": list(policy.exclusions.bot_authors),
            "generated_and_lockfiles": list(policy.exclusions.generated_and_lockfiles),
        },
        "schema_version": policy.schema_version,
        "mode": policy.mode,
        "org_profile": {
            "region": policy.org_profile.region,
            "sector": policy.org_profile.sector,
            "frameworks": list(policy.org_profile.frameworks),
        },
        "oversight": None
        if oversight is None
        else {
            "enabled": oversight.enabled,
            "compare_previous_window": oversight.compare_previous_window,
            "window_days": oversight.window_days,
            "large_pr_min_net_loc": oversight.large_pr_min_net_loc,
            "fast_approval_max_min": oversight.fast_approval_max_min,
            "min_contributors_k": oversight.min_contributors_k,
            "min_large_prs_n": oversight.min_large_prs_n,
            "contributor_window_days": oversight.contributor_window_days,
        },
        "yours_ip_hygiene": None
        if yours is None
        else {
            "enabled": yours.enabled,
            "copyleft_deny": list(yours.copyleft_deny),
            "copyleft_warn": list(yours.copyleft_warn),
            "check_source_maps": yours.check_source_maps,
        },
        "safe_compliance": None
        if safe is None
        else {
            "enabled": safe.enabled,
            "trigger_scope": safe.trigger_scope,
            "max_llm_files_per_pr": safe.max_llm_files_per_pr,
            "max_diff_chars_per_file": safe.max_diff_chars_per_file,
            "post_inline_comments": safe.post_inline_comments,
            "block_on_severity": safe.block_on_severity,
            "comment_language": safe.comment_language,
        },
        "lanes": list(policy.lanes),
        "context_notes_sha256": _sha256_hex(policy.context_notes),
    }


def _policy_fingerprint_mapping(policy: CognitivePolicy) -> dict[str, Any]:
    mapping = _policy_mapping(policy)
    mapping["org_profile"] = {
        **mapping["org_profile"],
        "data_classes": list(policy.org_profile.data_classes),
    }
    return mapping


def policy_fingerprint(policy: CognitivePolicy) -> str:
    canonical = json.dumps(
        _policy_fingerprint_mapping(policy), sort_keys=True, separators=(",", ":")
    )
    return _sha256_hex("firmsafe-checkpoint-policy:v1:" + canonical)


def _fingerprint_without_critical_path_rules(policy: CognitivePolicy) -> str:
    # A policy must have at least one critical code path, so the rules are left out
    # of the mapping here instead of removed from the policy.
    mapping = _policy_fingerprint_mapping(policy)
    del mapping["critical_path_rules"]
    canonical = json.dumps(mapping, sort_keys=True, separators=(",", ":"))
    return _sha256_hex("firmsafe-checkpoint-policy:v1:" + canonical)


def _restored_policy_matches(
    effective: CognitivePolicy,
    requested_policy: CognitivePolicy,
    requested_fingerprint: str,
) -> bool:
    """Whether a restored policy is the policy the scan was given.

    Outside heuristic mode both must be the same policy. A heuristic scan
    widens its critical code paths with what it finds in the repository (CODEOWNERS,
    branch rules, the file tree), so there every other setting must be the
    same, every requested path must be present and each further path must
    carry a basis from that discovery. What the discovery found cannot be
    checked without asking the repository again.
    """
    if requested_policy.policy_mode != "heuristic":
        return policy_fingerprint(effective) == requested_fingerprint
    if _fingerprint_without_critical_path_rules(effective) != _fingerprint_without_critical_path_rules(
        requested_policy
    ):
        return False

    def key(rule: CriticalPathRule) -> tuple[str, str, bool]:
        return (rule.raw_pattern, rule.basis, rule.ignore_case)

    restored = {key(rule) for rule in effective.critical_path_rules}
    wanted = {key(rule) for rule in requested_policy.critical_path_rules}
    further = restored - wanted
    return wanted <= restored and all(basis in DISCOVERY_BASES for _, basis, _ in further)


def _policy_from_mapping(
    data: Any, requested_policy: CognitivePolicy | None = None
) -> CognitivePolicy:
    try:
        if not isinstance(data, dict):
            raise ValueError
        try:
            encoded = json.dumps(
                data, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("utf-8")
        except (TypeError, ValueError):
            raise ValueError
        if len(encoded) > MAX_POLICY_BYTES:
            raise ValueError
        privacy = data["privacy"]
        thresholds = data["thresholds"]
        exclusions = data["exclusions"]
        rules = data["critical_path_rules"]
        if not isinstance(privacy, dict) or not isinstance(thresholds, dict):
            raise ValueError
        if not isinstance(exclusions, dict):
            raise ValueError
        if not isinstance(rules, list) or not rules:
            raise ValueError
        built_rules = []
        for item in rules:
            if not isinstance(item, dict):
                raise ValueError
            built_rules.append(
                make_critical_path_rule(
                    item["raw_pattern"],
                    basis=item["basis"],
                    ignore_case=item["ignore_case"],
                )
            )

        def string_tuple(value: Any) -> tuple[str, ...]:
            if not isinstance(value, list) or not all(
                isinstance(part, str) and part.strip() for part in value
            ):
                raise ValueError
            return tuple(value)

        def mapping_section(value: Any) -> dict[str, Any]:
            if not isinstance(value, dict):
                raise ValueError
            return value

        org = mapping_section(data["org_profile"])
        oversight = mapping_section(data["oversight"])
        yours = mapping_section(data["yours_ip_hygiene"])
        safe = mapping_section(data["safe_compliance"])
        lanes = string_tuple(data["lanes"])
        notes_digest = data["context_notes_sha256"]
        if (
            not isinstance(notes_digest, str)
            or len(notes_digest) != 64
            or any(char not in "0123456789abcdef" for char in notes_digest)
        ):
            raise ValueError
        if requested_policy is None:
            context_notes = ""
            data_classes: tuple[str, ...] = ()
        else:
            context_notes = requested_policy.context_notes
            data_classes = requested_policy.org_profile.data_classes

        return CognitivePolicy(
            spec_version=data["spec_version"],
            policy_owner=data["policy_owner"],
            window_days=data["window_days"],
            policy_mode=data["policy_mode"],
            privacy=PrivacyConfig(
                min_distinct_contributors_k=privacy["min_distinct_contributors_k"],
                min_large_prs_n=privacy["min_large_prs_n"],
                contributor_window_days=privacy["contributor_window_days"],
            ),
            thresholds=ThresholdsConfig(
                large_pr_net_loc=thresholds["large_pr_net_loc"],
                fast_approval_minutes=thresholds["fast_approval_minutes"],
            ),
            critical_path_rules=tuple(built_rules),
            exclusions=ExclusionsConfig(
                bot_authors=string_tuple(exclusions["bot_authors"]),
                generated_and_lockfiles=string_tuple(exclusions["generated_and_lockfiles"]),
            ),
            schema_version=data["schema_version"],
            mode=data["mode"],
            org_profile=OrgProfile(
                region=org["region"],
                sector=org["sector"],
                data_classes=data_classes,
                frameworks=string_tuple(org["frameworks"]),
            ),
            oversight=OversightConfig(
                enabled=oversight["enabled"],
                compare_previous_window=oversight["compare_previous_window"],
                window_days=oversight["window_days"],
                large_pr_min_net_loc=oversight["large_pr_min_net_loc"],
                fast_approval_max_min=oversight["fast_approval_max_min"],
                min_contributors_k=oversight["min_contributors_k"],
                min_large_prs_n=oversight["min_large_prs_n"],
                contributor_window_days=oversight["contributor_window_days"],
            ),
            yours_ip_hygiene=YoursIPHygieneConfig(
                enabled=yours["enabled"],
                copyleft_deny=string_tuple(yours["copyleft_deny"]),
                copyleft_warn=string_tuple(yours["copyleft_warn"]),
                check_source_maps=yours["check_source_maps"],
            ),
            safe_compliance=SafeComplianceConfig(
                enabled=safe["enabled"],
                trigger_scope=safe["trigger_scope"],
                max_llm_files_per_pr=safe["max_llm_files_per_pr"],
                max_diff_chars_per_file=safe["max_diff_chars_per_file"],
                post_inline_comments=safe["post_inline_comments"],
                block_on_severity=safe["block_on_severity"],
                comment_language=safe["comment_language"],
            ),
            lanes=lanes,
            context_notes=context_notes,
        )
    except (KeyError, TypeError, ValueError, PolicyConfigError):
        raise PolicyConfigError("checkpoint file is invalid") from None


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_time(value: Any, *, optional: bool = False) -> datetime | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value.strip():
        raise PolicyConfigError("checkpoint file is invalid")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise PolicyConfigError("checkpoint file is invalid") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _record_to_mapping(record: PullRequestRecord) -> dict[str, Any]:
    return {
        "created_at": _iso(record.created_at),
        "merged_at": _iso(record.merged_at),
        "author_token": record.author_token,
        "is_bot_author": record.is_bot_author,
        "labels": list(record.labels),
        "files": [
            {
                "filename": item.filename,
                "additions": item.additions,
                "deletions": item.deletions,
                "status": item.status,
            }
            for item in record.files
        ],
        "reviews": [
            {
                "reviewer_token": item.reviewer_token,
                "state": item.state,
                "submitted_at": _iso(item.submitted_at),
                "is_substantive_body": item.is_substantive_body,
                "is_bot": item.is_bot,
            }
            for item in record.reviews
        ],
        "inline_comments": [
            {
                "author_token": item.author_token,
                "created_at": _iso(item.created_at),
                "is_bot": item.is_bot,
            }
            for item in record.inline_comments
        ],
        "commits": [
            {
                "authored_at": _iso(item.authored_at),
                "committed_at": _iso(item.committed_at),
                "is_merge_commit": item.is_merge_commit,
                "has_human_coauthor_trailer": item.has_human_coauthor_trailer,
            }
            for item in record.commits
        ],
        "conversation_comments": [
            {
                "author_token": item.author_token,
                "created_at": _iso(item.created_at),
                "is_bot": item.is_bot,
            }
            for item in record.conversation_comments
        ],
    }


def _is_count(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= 0


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _is_bool(value: Any) -> bool:
    return isinstance(value, bool)


def _record_from_mapping(data: Any) -> PullRequestRecord:
    try:
        if not isinstance(data, dict):
            raise ValueError
        created_at = _parse_time(data["created_at"])
        merged_at = _parse_time(data["merged_at"])
        author_token = data["author_token"]
        if not _is_text(author_token) or not _is_bool(data["is_bot_author"]):
            raise ValueError
        labels = data["labels"]
        if not isinstance(labels, list) or not all(isinstance(label, str) for label in labels):
            raise ValueError

        files_raw = data["files"]
        if not isinstance(files_raw, list):
            raise ValueError
        files = []
        for item in files_raw:
            if not isinstance(item, dict):
                raise ValueError
            filename = item["filename"]
            status = item["status"]
            if not _is_text(filename) or not _is_text(status):
                raise ValueError
            if not _is_count(item["additions"]) or not _is_count(item["deletions"]):
                raise ValueError
            files.append(
                FileStat(
                    filename=filename,
                    additions=item["additions"],
                    deletions=item["deletions"],
                    status=status,
                )
            )

        reviews_raw = data["reviews"]
        if not isinstance(reviews_raw, list):
            raise ValueError
        reviews = []
        for item in reviews_raw:
            if not isinstance(item, dict):
                raise ValueError
            if not _is_text(item["reviewer_token"]) or not _is_text(item["state"]):
                raise ValueError
            if not _is_bool(item["is_substantive_body"]) or not _is_bool(item["is_bot"]):
                raise ValueError
            reviews.append(
                ReviewEvent(
                    reviewer_token=item["reviewer_token"],
                    state=item["state"],
                    submitted_at=_parse_time(item["submitted_at"]),
                    is_substantive_body=item["is_substantive_body"],
                    is_bot=item["is_bot"],
                )
            )

        def build_comments(key: str) -> tuple[CommentEvent, ...]:
            raw = data[key]
            if not isinstance(raw, list):
                raise ValueError
            built = []
            for item in raw:
                if not isinstance(item, dict):
                    raise ValueError
                if not _is_text(item["author_token"]) or not _is_bool(item["is_bot"]):
                    raise ValueError
                built.append(
                    CommentEvent(
                        author_token=item["author_token"],
                        created_at=_parse_time(item["created_at"]),
                        is_bot=item["is_bot"],
                    )
                )
            return tuple(built)

        inline_comments = build_comments("inline_comments")
        conversation_comments = build_comments("conversation_comments")

        commits_raw = data["commits"]
        if not isinstance(commits_raw, list):
            raise ValueError
        commits = []
        for item in commits_raw:
            if not isinstance(item, dict):
                raise ValueError
            if not _is_bool(item["is_merge_commit"]) or not _is_bool(
                item["has_human_coauthor_trailer"]
            ):
                raise ValueError
            commits.append(
                CommitEvent(
                    authored_at=_parse_time(item["authored_at"]),
                    committed_at=_parse_time(item["committed_at"]),
                    is_merge_commit=item["is_merge_commit"],
                    has_human_coauthor_trailer=item["has_human_coauthor_trailer"],
                )
            )

        return PullRequestRecord(
            created_at=created_at,
            merged_at=merged_at,
            author_token=author_token,
            is_bot_author=data["is_bot_author"],
            labels=tuple(labels),
            files=tuple(files),
            reviews=tuple(reviews),
            inline_comments=inline_comments,
            commits=tuple(commits),
            conversation_comments=conversation_comments,
        )
    except (KeyError, TypeError, ValueError, PolicyConfigError):
        raise PolicyConfigError("checkpoint file is invalid") from None


def _pending_to_mapping(item: PendingPR) -> dict[str, Any]:
    return {
        "number": item.number,
        "created_at": _iso(item.created_at),
        "merged_at": _iso(item.merged_at),
        "author_token": item.author_token,
        "labels": list(item.labels),
        "in_metrics_window": item.in_metrics_window,
    }


def _pending_from_mapping(data: Any) -> PendingPR:
    try:
        if not isinstance(data, dict):
            raise ValueError
        labels = data["labels"]
        if not isinstance(labels, list) or not all(isinstance(label, str) for label in labels):
            raise ValueError
        if not _is_text(data["author_token"]) or not _is_bool(data["in_metrics_window"]):
            raise ValueError
        return PendingPR(
            number=data["number"],
            created_at=_parse_time(data["created_at"]),
            merged_at=_parse_time(data["merged_at"]),
            author_token=data["author_token"],
            labels=tuple(labels),
            in_metrics_window=data["in_metrics_window"],
        )
    except (KeyError, TypeError, ValueError, PolicyConfigError):
        raise PolicyConfigError("checkpoint file is invalid") from None


def _count(value: Any) -> int:
    if not _is_count(value) or value > MAX_CHECKPOINT_COUNT:
        raise PolicyConfigError("checkpoint file is invalid")
    return value


def serialize_checkpoint(state: CheckpointState) -> dict[str, Any]:
    return {
        "schema_version": CHECKPOINT_SCHEMA_VERSION,
        "provider": state.provider,
        "repo_fingerprint": state.repo_fingerprint,
        "scan_parameters": {
            "requested_policy_fingerprint": state.requested_policy_fingerprint,
            "scanned_at_utc": _iso(state.scanned_at),
            "metrics_cutoff_utc": _iso(state.metrics_cutoff),
            "privacy_cutoff_utc": _iso(state.privacy_cutoff),
        },
        "effective_policy": _policy_mapping(state.effective_policy),
        "phase": state.phase,
        "listing_page": state.listing_page,
        "pending": [_pending_to_mapping(item) for item in state.pending],
        "records": [_record_to_mapping(item) for item in state.records],
        "analyzed": state.analyzed,
        "critical_path_prs": state.critical_path_prs,
        "skipped": state.skipped,
        "pseudonymizer_key": state.key.hex(),
    }


def deserialize_checkpoint(
    data: Any, requested_policy: CognitivePolicy | None = None
) -> CheckpointState:
    try:
        if not isinstance(data, dict) or data.get("schema_version") != CHECKPOINT_SCHEMA_VERSION:
            raise PolicyConfigError("checkpoint file is invalid")
        provider = data.get("provider")
        if provider not in ("github", "gitlab"):
            raise PolicyConfigError("checkpoint file is invalid")
        if any(key not in CHECKPOINT_KEYS for key in data):
            raise PolicyConfigError("checkpoint file is invalid")
        fingerprint = data["repo_fingerprint"]
        if not isinstance(fingerprint, str) or len(fingerprint) != 64:
            raise PolicyConfigError("checkpoint file is invalid")
        parameters = data["scan_parameters"]
        if not isinstance(parameters, dict):
            raise PolicyConfigError("checkpoint file is invalid")
        requested = parameters["requested_policy_fingerprint"]
        if not isinstance(requested, str) or len(requested) != 64:
            raise PolicyConfigError("checkpoint file is invalid")
        phase = data["phase"]
        if phase not in ("discover", "listing", "fetching"):
            raise PolicyConfigError("checkpoint file is invalid")
        listing_page = data["listing_page"]
        if isinstance(listing_page, bool) or not isinstance(listing_page, int) or listing_page < 1:
            raise PolicyConfigError("checkpoint file is invalid")
        key_hex = data["pseudonymizer_key"]
        if not isinstance(key_hex, str) or len(key_hex) != 64:
            raise PolicyConfigError("checkpoint file is invalid")
        try:
            key = bytes.fromhex(key_hex)
        except ValueError:
            raise PolicyConfigError("checkpoint file is invalid") from None
        if len(key) != 32:
            raise PolicyConfigError("checkpoint file is invalid")
        pending_raw = data["pending"]
        records_raw = data["records"]
        if not isinstance(pending_raw, list) or not isinstance(records_raw, list):
            raise PolicyConfigError("checkpoint file is invalid")
        scanned_at = _parse_time(parameters["scanned_at_utc"])
        metrics_cutoff = _parse_time(parameters["metrics_cutoff_utc"])
        privacy_cutoff = _parse_time(parameters["privacy_cutoff_utc"])
        if not (privacy_cutoff <= metrics_cutoff <= scanned_at):
            raise PolicyConfigError("checkpoint file is invalid")
        if phase in ("discover", "fetching") and listing_page != 1:
            raise PolicyConfigError("checkpoint file is invalid")
        if listing_page > MAX_CHECKPOINT_LISTING_PAGE:
            raise PolicyConfigError("checkpoint file is invalid")
        pending = tuple(_pending_from_mapping(item) for item in pending_raw)
        records = tuple(_record_from_mapping(item) for item in records_raw)
        analyzed = _count(data["analyzed"])
        critical_path_prs = _count(data["critical_path_prs"])
        skipped = _count(data["skipped"])
        if phase == "discover":
            if pending or records or analyzed or critical_path_prs or skipped:
                raise PolicyConfigError("checkpoint file is invalid")
        elif phase == "listing":
            if records or analyzed or critical_path_prs:
                raise PolicyConfigError("checkpoint file is invalid")
        else:  # fetching
            recomputed_critical_path_prs = sum(
                1 for record in records if record.merged_at >= metrics_cutoff
            )
            if critical_path_prs != recomputed_critical_path_prs or analyzed < recomputed_critical_path_prs:
                raise PolicyConfigError("checkpoint file is invalid")
            critical_path_prs = recomputed_critical_path_prs
        effective_policy = _policy_from_mapping(data["effective_policy"], requested_policy)
        if requested_policy is not None and not _restored_policy_matches(
            effective_policy, requested_policy, requested
        ):
            raise PolicyConfigError("checkpoint does not match this scan policy")
        return CheckpointState(
            repo_fingerprint=fingerprint,
            requested_policy_fingerprint=requested,
            effective_policy=effective_policy,
            scanned_at=scanned_at,
            metrics_cutoff=metrics_cutoff,
            privacy_cutoff=privacy_cutoff,
            phase=phase,
            listing_page=listing_page,
            pending=pending,
            records=records,
            analyzed=analyzed,
            critical_path_prs=critical_path_prs,
            skipped=skipped,
            key=key,
            provider=provider,
        )
    except KeyError:
        raise PolicyConfigError("checkpoint file is invalid") from None


def load_checkpoint(
    path: str | os.PathLike[str], requested_policy: CognitivePolicy | None = None
) -> CheckpointState | None:
    """Read a checkpoint, or return None when the file does not exist.

    The path is opened without following symbolic links, checked for a regular
    file and size before reading, and read with a bounded size. With
    ``requested_policy``, the restored effective policy is checked against
    that policy and takes the free-form policy fields from it.
    """
    target = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(str(target), flags)
    except FileNotFoundError:
        return None
    except OSError:
        raise PolicyConfigError("checkpoint file could not be read") from None
    try:
        try:
            info = os.fstat(descriptor)
        except OSError:
            raise PolicyConfigError("checkpoint file could not be read") from None
        if not stat.S_ISREG(info.st_mode):
            raise PolicyConfigError("checkpoint file could not be read")
        if info.st_size > MAX_CHECKPOINT_BYTES:
            raise PolicyConfigError("checkpoint file is too large")
        try:
            with os.fdopen(descriptor, "rb") as handle:
                descriptor = -1
                raw = handle.read(MAX_CHECKPOINT_BYTES + 1)
        except OSError:
            raise PolicyConfigError("checkpoint file could not be read") from None
    finally:
        if descriptor != -1:
            try:
                os.close(descriptor)
            except OSError:
                pass
    if len(raw) > MAX_CHECKPOINT_BYTES:
        raise PolicyConfigError("checkpoint file is too large")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise PolicyConfigError("checkpoint file is invalid") from None
    return deserialize_checkpoint(data, requested_policy)


def save_checkpoint(path: str | os.PathLike[str], state: CheckpointState) -> None:
    """Write the checkpoint as JSON with owner-only permissions.

    The path is opened without following symbolic links and the opened target
    must be a regular file.
    """
    payload = json.dumps(serialize_checkpoint(state), separators=(",", ":"), ensure_ascii=True)
    target = Path(path)
    data = payload.encode("utf-8")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    descriptor = os.open(str(target), flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError("checkpoint path is not a regular file")
        try:
            os.fchmod(descriptor, 0o600)
        except OSError:
            pass
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = -1
            handle.write(data)
    finally:
        if descriptor != -1:
            try:
                os.close(descriptor)
            except OSError:
                pass


def delete_checkpoint(path: str | os.PathLike[str]) -> None:
    try:
        Path(path).unlink(missing_ok=True)
    except OSError:
        pass
