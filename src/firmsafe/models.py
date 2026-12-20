"""Domain models and canonical exit codes for firmsafe.

No class in this module holds source diffs, file contents, raw account
logins, raw pull request numbers or raw commit SHAs. Only pseudonymous
tokens, timestamps, labels and aggregate counts are carried.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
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


class LLMProviderError(ApiBudgetError):
    """The configured language-model endpoint failed. Exits with EXIT_API_BUDGET."""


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


# How a module in a critical code path was found. Lower rank means higher confidence.
BASIS_COGNITIVE_MD = "COGNITIVE_MD"
BASIS_CODEOWNERS = "CODEOWNERS"
BASIS_BRANCH_RULE = "BRANCH_RULE"
BASIS_FILE_TREE = "FILE_TREE"
BASIS_KEYWORD = "KEYWORD"
CRITICAL_PATH_BASES: tuple[str, ...] = (
    BASIS_COGNITIVE_MD,
    BASIS_CODEOWNERS,
    BASIS_BRANCH_RULE,
    BASIS_FILE_TREE,
    BASIS_KEYWORD,
)
BASIS_RANK: dict[str, int] = {name: rank for rank, name in enumerate(CRITICAL_PATH_BASES)}


def higher_confidence_basis(first: str, second: str) -> str:
    """Return the better-founded of two bases when both found one module."""
    return first if BASIS_RANK[first] <= BASIS_RANK[second] else second


@dataclass(frozen=True, slots=True)
class CriticalPathRule:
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
            raise ValueError("unknown critical code path basis")
        if not isinstance(self.ignore_case, bool):
            raise ValueError("ignore_case must be true or false")
        if bool(self.regex.flags & re.IGNORECASE) != self.ignore_case:
            raise ValueError("the compiled pattern and ignore_case must agree")


# --- v0.2 policy configuration ---------------------------------------------

POLICY_MODES: tuple[str, ...] = ("internal", "diligence")
ORG_REGIONS: frozenset[str] = frozenset({"EU", "UK", "US", "GLOBAL"})
ORG_SECTORS: frozenset[str] = frozenset(
    {"saas", "fintech", "healthtech", "ai_vendor", "ecommerce", "other"}
)
ORG_FRAMEWORKS: frozenset[str] = frozenset(
    {"ISO_27001_2022", "SOC_2", "GDPR", "DORA", "EU_AI_ACT"}
)
SAFE_TRIGGER_SCOPES: frozenset[str] = frozenset(
    {"critical_paths_only", "critical_paths_and_signals", "all_code"}
)
SAFE_BLOCK_SEVERITIES: frozenset[str] = frozenset({"none", "critical", "high"})
SAFE_COMMENT_LANGUAGES: frozenset[str] = frozenset(
    {"en", "de", "es", "fr", "it", "nl", "pl"}
)
DEFAULT_LANES: tuple[str, ...] = ("oversight", "yours")
MAX_CONTEXT_NOTES_CHARS = 2000

DEFAULT_COPYLEFT_DENY: tuple[str, ...] = (
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "GPL-2.0-only",
    "SSPL-1.0",
)
DEFAULT_COPYLEFT_WARN: tuple[str, ...] = (
    "LGPL-3.0-only",
    "MPL-2.0",
    "BUSL-1.1",
)


def _require_bool(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise PolicyConfigError(f"{name} must be true or false")
    return value


@dataclass(frozen=True, slots=True)
class OrgProfile:
    region: str = "GLOBAL"
    sector: str = "other"
    data_classes: tuple[str, ...] = ()
    frameworks: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.region, str) or self.region not in ORG_REGIONS:
            raise PolicyConfigError("org_profile.region must be one of EU, UK, US, GLOBAL")
        if not isinstance(self.sector, str) or self.sector not in ORG_SECTORS:
            raise PolicyConfigError("org_profile.sector is not supported")
        if not isinstance(self.data_classes, tuple):
            raise PolicyConfigError("org_profile.data_classes must be a tuple")
        for item in self.data_classes:
            if not isinstance(item, str) or not item.strip():
                raise PolicyConfigError("org_profile.data_classes items must be non-empty strings")
        if not isinstance(self.frameworks, tuple):
            raise PolicyConfigError("org_profile.frameworks must be a tuple")
        for item in self.frameworks:
            if not isinstance(item, str) or item not in ORG_FRAMEWORKS:
                raise PolicyConfigError("org_profile.frameworks contains an unsupported framework")


@dataclass(frozen=True, slots=True)
class OversightConfig:
    enabled: bool = True
    compare_previous_window: bool = False
    window_days: int = 90
    large_pr_min_net_loc: int = 200
    fast_approval_max_min: float = 3.0
    min_contributors_k: int = MIN_K_FLOOR
    min_large_prs_n: int = MIN_N_FLOOR
    contributor_window_days: int = 180

    def __post_init__(self) -> None:
        _require_bool(self.enabled, "oversight.enabled")
        _require_bool(self.compare_previous_window, "oversight.compare_previous_window")
        _require_int(self.window_days, "oversight.window_days")
        if not 1 <= self.window_days <= MAX_WINDOW_DAYS:
            raise PolicyConfigError("window_days must be between 1 and 366")
        _require_int(self.large_pr_min_net_loc, "oversight.large_pr_min_net_loc")
        if self.large_pr_min_net_loc < 1:
            raise PolicyConfigError("large_pr_net_loc must be at least 1")
        if isinstance(self.fast_approval_max_min, bool) or not isinstance(
            self.fast_approval_max_min, (int, float)
        ):
            raise PolicyConfigError("oversight.fast_approval_max_min must be a number")
        if self.fast_approval_max_min <= 0:
            raise PolicyConfigError("fast_approval_minutes must be above 0")
        object.__setattr__(self, "fast_approval_max_min", float(self.fast_approval_max_min))
        PrivacyConfig(
            min_distinct_contributors_k=self.min_contributors_k,
            min_large_prs_n=self.min_large_prs_n,
            contributor_window_days=self.contributor_window_days,
        )


@dataclass(frozen=True, slots=True)
class YoursIPHygieneConfig:
    enabled: bool = True
    copyleft_deny: tuple[str, ...] = DEFAULT_COPYLEFT_DENY
    copyleft_warn: tuple[str, ...] = DEFAULT_COPYLEFT_WARN
    check_source_maps: bool = True

    def __post_init__(self) -> None:
        _require_bool(self.enabled, "yours_ip_hygiene.enabled")
        _require_bool(self.check_source_maps, "yours_ip_hygiene.check_source_maps")
        for name in ("copyleft_deny", "copyleft_warn"):
            value = getattr(self, name)
            if not isinstance(value, tuple):
                raise PolicyConfigError(f"{name} must be a tuple")
            for item in value:
                if not isinstance(item, str) or not item.strip():
                    raise PolicyConfigError(f"{name} items must be non-empty strings")


@dataclass(frozen=True, slots=True)
class SafeComplianceConfig:
    enabled: bool = False
    trigger_scope: str = "critical_paths_and_signals"
    max_llm_files_per_pr: int = 25
    max_diff_chars_per_file: int = 12000
    post_inline_comments: bool = False
    block_on_severity: str = "none"
    comment_language: str = "en"

    def __post_init__(self) -> None:
        _require_bool(self.enabled, "safe_compliance.enabled")
        if self.trigger_scope not in SAFE_TRIGGER_SCOPES:
            raise PolicyConfigError("safe_compliance.trigger_scope is not supported")
        _require_int(self.max_llm_files_per_pr, "safe_compliance.max_llm_files_per_pr")
        if self.max_llm_files_per_pr < 1:
            raise PolicyConfigError("max_llm_files_per_pr must be at least 1")
        _require_int(self.max_diff_chars_per_file, "safe_compliance.max_diff_chars_per_file")
        if self.max_diff_chars_per_file < 1:
            raise PolicyConfigError("max_diff_chars_per_file must be at least 1")
        _require_bool(self.post_inline_comments, "safe_compliance.post_inline_comments")
        if self.block_on_severity not in SAFE_BLOCK_SEVERITIES:
            raise PolicyConfigError("safe_compliance.block_on_severity is not supported")
        if self.comment_language not in SAFE_COMMENT_LANGUAGES:
            raise PolicyConfigError("safe_compliance.comment_language is not supported")


@dataclass(frozen=True, slots=True)
class CognitivePolicy:
    spec_version: str
    policy_owner: str
    window_days: int
    policy_mode: Literal["explicit", "heuristic"]
    privacy: PrivacyConfig
    thresholds: ThresholdsConfig
    critical_path_rules: tuple[CriticalPathRule, ...]
    exclusions: ExclusionsConfig
    schema_version: str = "0.1.0"
    mode: str = "internal"
    org_profile: OrgProfile = field(default_factory=OrgProfile)
    oversight: OversightConfig | None = None
    yours_ip_hygiene: YoursIPHygieneConfig | None = None
    safe_compliance: SafeComplianceConfig | None = None
    lanes: tuple[str, ...] = DEFAULT_LANES
    context_notes: str = ""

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
        if not self.critical_path_rules:
            raise PolicyConfigError("critical_paths must not be empty")
        for rule in self.critical_path_rules:
            if not isinstance(rule, CriticalPathRule):
                raise PolicyConfigError("critical_path_rules must contain CriticalPathRule values")
        if self.policy_mode == "explicit" and any(
            rule.basis != BASIS_COGNITIVE_MD for rule in self.critical_path_rules
        ):
            raise PolicyConfigError("an explicit policy may only use COGNITIVE.md rules")
        if self.schema_version not in ("0.1.0", "0.2.0"):
            raise PolicyConfigError('schema_version must be "0.1.0" or "0.2.0"')
        if self.mode not in POLICY_MODES:
            raise PolicyConfigError("mode must be 'internal' or 'diligence'")
        if not isinstance(self.org_profile, OrgProfile):
            raise PolicyConfigError("org_profile must be an OrgProfile")
        if self.oversight is None:
            object.__setattr__(
                self,
                "oversight",
                OversightConfig(
                    window_days=self.window_days,
                    large_pr_min_net_loc=self.thresholds.large_pr_net_loc,
                    fast_approval_max_min=self.thresholds.fast_approval_minutes,
                    min_contributors_k=self.privacy.min_distinct_contributors_k,
                    min_large_prs_n=self.privacy.min_large_prs_n,
                    contributor_window_days=self.privacy.contributor_window_days,
                ),
            )
        elif not isinstance(self.oversight, OversightConfig):
            raise PolicyConfigError("oversight must be an OversightConfig")
        if self.yours_ip_hygiene is None:
            object.__setattr__(self, "yours_ip_hygiene", YoursIPHygieneConfig())
        elif not isinstance(self.yours_ip_hygiene, YoursIPHygieneConfig):
            raise PolicyConfigError("yours_ip_hygiene must be a YoursIPHygieneConfig")
        if self.safe_compliance is None:
            object.__setattr__(self, "safe_compliance", SafeComplianceConfig())
        elif not isinstance(self.safe_compliance, SafeComplianceConfig):
            raise PolicyConfigError("safe_compliance must be a SafeComplianceConfig")
        if not isinstance(self.lanes, tuple) or not self.lanes:
            raise PolicyConfigError("lanes must be a non-empty tuple")
        for lane in self.lanes:
            if lane not in ("oversight", "yours", "safe"):
                raise PolicyConfigError("lanes contains an unsupported lane")
        if not isinstance(self.context_notes, str):
            raise PolicyConfigError("context_notes must be text")
        if len(self.context_notes) > MAX_CONTEXT_NOTES_CHARS:
            object.__setattr__(self, "context_notes", self.context_notes[:MAX_CONTEXT_NOTES_CHARS])

    @property
    def contributor_window_days(self) -> int:
        """Contributors are always counted over at least the scan window."""
        return max(self.privacy.contributor_window_days, self.window_days)

    @property
    def critical_paths(self) -> tuple[str, ...]:
        """The raw critical code path patterns as written in the policy."""
        return tuple(rule.raw_pattern for rule in self.critical_path_rules)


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
    large_critical_path_pr_count: int | None = None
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
                self.large_critical_path_pr_count,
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
                    self.large_critical_path_pr_count,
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


# --- Lane B (yours IP hygiene) receipts ------------------------------------

YOURS_RULE_COPYLEFT_DENY = "COPYLEFT_DENY"
YOURS_RULE_COPYLEFT_WARN = "COPYLEFT_WARN"
YOURS_RULE_UNKNOWN_LICENSE = "UNKNOWN_LICENSE"
YOURS_RULE_EXPOSED_SOURCE_MAP = "EXPOSED_SOURCE_MAP_CONFIG"
YOURS_RULE_IDS: tuple[str, ...] = (
    YOURS_RULE_COPYLEFT_DENY,
    YOURS_RULE_COPYLEFT_WARN,
    YOURS_RULE_UNKNOWN_LICENSE,
    YOURS_RULE_EXPOSED_SOURCE_MAP,
)
YOURS_FINDING_COUNT_KEYS: tuple[str, ...] = (
    "COPYLEFT_DENY",
    "COPYLEFT_WARN",
    "UNKNOWN_LICENSE",
    "SOURCE_MAP",
)
SEVERITIES: frozenset[str] = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
MAX_PACKAGE_NAME_CHARS = 256
MAX_PACKAGE_VERSION_CHARS = 256
MAX_MANIFEST_PATH_CHARS = 512
MAX_SPDX_ID_CHARS = 128
MAX_SAFE_FILE_PATH_CHARS = 512
MAX_SAFE_MODULE_PATH_CHARS = 256


@dataclass(frozen=True, slots=True)
class YoursFinding:
    """One receipt-safe finding: no file contents, diffs or local paths."""

    rule_id: str
    severity: str
    manifest_path: str
    package_name: str | None = None
    package_version: str | None = None
    spdx_id: str | None = None
    deal_consequence_tag: str = ""

    def __post_init__(self) -> None:
        if self.rule_id not in YOURS_RULE_IDS:
            raise ValueError("unknown yours rule id")
        if self.severity not in SEVERITIES:
            raise ValueError("unknown severity")
        if not isinstance(self.manifest_path, str) or not self.manifest_path.strip():
            raise ValueError("manifest_path must be a non-empty string")
        if len(self.manifest_path) > MAX_MANIFEST_PATH_CHARS:
            raise ValueError("manifest_path is too long")
        if any(char in self.manifest_path for char in ("\r", "\n", "\x00")):
            raise ValueError("manifest_path must not contain line breaks or NUL")
        if not isinstance(self.deal_consequence_tag, str) or not self.deal_consequence_tag:
            raise ValueError("deal_consequence_tag is required")
        limits = {
            "package_name": MAX_PACKAGE_NAME_CHARS,
            "package_version": MAX_PACKAGE_VERSION_CHARS,
            "spdx_id": MAX_SPDX_ID_CHARS,
        }
        for name, limit in limits.items():
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f"{name} must be a non-empty string or None")
            if isinstance(value, str) and len(value) > limit:
                raise ValueError(f"{name} is too long")
            if isinstance(value, str) and any(char in value for char in ("\r", "\n", "\x00")):
                raise ValueError(f"{name} must not contain line breaks or NUL")

    def to_receipt(self) -> dict[str, str | None]:
        """The exact fields a receipt may carry for one finding."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "manifest_path": self.manifest_path,
            "package_name": self.package_name,
            "package_version": self.package_version,
            "spdx_id": self.spdx_id,
            "deal_consequence_tag": self.deal_consequence_tag,
        }


@dataclass(frozen=True, slots=True)
class YoursLaneResult:
    status: str = "COMPLETED"
    manifests_scanned: int = 0
    sbom_used: bool = False
    findings: tuple[YoursFinding, ...] = ()

    def __post_init__(self) -> None:
        if self.status not in ("COMPLETED", "DISABLED"):
            raise ValueError("unknown lane status")
        if isinstance(self.manifests_scanned, bool) or not isinstance(self.manifests_scanned, int):
            raise ValueError("manifests_scanned must be an integer")
        if self.manifests_scanned < 0:
            raise ValueError("manifests_scanned must not be negative")
        if not isinstance(self.sbom_used, bool):
            raise ValueError("sbom_used must be true or false")
        if not isinstance(self.findings, tuple):
            raise ValueError("findings must be a tuple")
        if any(not isinstance(item, YoursFinding) for item in self.findings):
            raise ValueError("findings must contain YoursFinding values")

    @property
    def finding_counts(self) -> dict[str, int]:
        counts = {key: 0 for key in YOURS_FINDING_COUNT_KEYS}
        for finding in self.findings:
            key = (
                "SOURCE_MAP"
                if finding.rule_id == YOURS_RULE_EXPOSED_SOURCE_MAP
                else finding.rule_id
            )
            counts[key] = counts.get(key, 0) + 1
        return counts

    def to_receipt(self) -> dict[str, object]:
        """Serialize the lane in the schema 0.2.0 receipt shape."""
        return {
            "status": self.status,
            "manifests_scanned": self.manifests_scanned,
            "sbom_used": self.sbom_used,
            "finding_counts": self.finding_counts,
            "findings": [finding.to_receipt() for finding in self.findings],
        }


LicenseFinding = YoursFinding


# --- Lane C (safe compliance drift) receipts --------------------------------

SAFE_FINDING_COUNT_KEYS: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


@dataclass(frozen=True, slots=True)
class SafeFinding:
    """Structured compliance finding: receipt fields only, never model prose."""

    finding_id: str
    control_id: str
    signal_category: str
    severity: str
    confidence: float
    module_path: str
    file_path: str
    line_number: int
    framework_clauses: tuple[str, ...]
    deal_consequence_tag: str

    def __post_init__(self) -> None:
        if not isinstance(self.finding_id, str) or not re.fullmatch(r"[0-9a-f]{64}", self.finding_id):
            raise ValueError("finding_id must be a 64-character lowercase hex digest")
        if not isinstance(self.control_id, str) or not self.control_id.strip():
            raise ValueError("control_id is required")
        if not isinstance(self.signal_category, str) or not self.signal_category.strip():
            raise ValueError("signal_category is required")
        if self.severity not in SEVERITIES:
            raise ValueError("unknown severity")
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)):
            raise ValueError("confidence must be a number")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be between 0 and 1")
        object.__setattr__(self, "confidence", float(self.confidence))
        if not isinstance(self.module_path, str) or not self.module_path.strip():
            raise ValueError("module_path is required")
        if len(self.module_path) > MAX_SAFE_MODULE_PATH_CHARS:
            raise ValueError("module_path is too long")
        if not isinstance(self.file_path, str) or not self.file_path.strip():
            raise ValueError("file_path is required")
        if len(self.file_path) > MAX_SAFE_FILE_PATH_CHARS:
            raise ValueError("file_path is too long")
        if any(char in self.file_path or char in self.module_path for char in ("\r", "\n", "\x00")):
            raise ValueError("paths must not contain line breaks or NUL")
        if isinstance(self.line_number, bool) or not isinstance(self.line_number, int):
            raise ValueError("line_number must be an integer")
        if self.line_number < 1:
            raise ValueError("line_number must be positive")
        if not isinstance(self.framework_clauses, tuple):
            raise ValueError("framework_clauses must be a tuple")
        for clause in self.framework_clauses:
            if not isinstance(clause, str) or not clause.strip():
                raise ValueError("framework clauses must be non-empty strings")
        if not isinstance(self.deal_consequence_tag, str) or not self.deal_consequence_tag.strip():
            raise ValueError("deal_consequence_tag is required")

    def to_receipt(self) -> dict[str, object]:
        return {
            "finding_id": self.finding_id,
            "control_id": self.control_id,
            "signal_category": self.signal_category,
            "severity": self.severity,
            "confidence": self.confidence,
            "module_path": self.module_path,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "framework_clauses": list(self.framework_clauses),
            "deal_consequence_tag": self.deal_consequence_tag,
        }


@dataclass(frozen=True, slots=True)
class SafeLaneResult:
    status: str = "COMPLETED"
    files_triaged: int = 0
    files_evaluated_by_llm: int = 0
    llm_calls_made: int = 0
    findings: tuple[SafeFinding, ...] = ()

    def __post_init__(self) -> None:
        if self.status not in (
            "COMPLETED",
            "NO_CONTROL_SIGNALS",
            "DISABLED",
            "NO_PROVIDER",
            "FAILED",
        ):
            raise ValueError("unknown safe lane status")
        for name in ("files_triaged", "files_evaluated_by_llm", "llm_calls_made"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not isinstance(self.findings, tuple):
            raise ValueError("findings must be a tuple")
        if any(not isinstance(item, SafeFinding) for item in self.findings):
            raise ValueError("findings must contain SafeFinding values")

    @property
    def finding_counts(self) -> dict[str, int]:
        counts = {key: 0 for key in SAFE_FINDING_COUNT_KEYS}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def to_receipt(self) -> dict[str, object]:
        return {
            "status": self.status,
            "files_triaged": self.files_triaged,
            "files_evaluated_by_llm": self.files_evaluated_by_llm,
            "llm_calls_made": self.llm_calls_made,
            "finding_counts": self.finding_counts,
            "findings": [finding.to_receipt() for finding in self.findings],
        }
