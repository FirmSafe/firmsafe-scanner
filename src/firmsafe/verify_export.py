"""Zero-dependency verifier for firmsafe exports (SPEC.md 4.8B).

Standard library only: this module must run with no packages installed.
It never prints a key or value taken from the file it checks. A failure is
reported as a fixed rule ID plus a structural path made of known key names
and array indexes, with ``<unknown_key>`` standing in for anything else.

One exception exists for ``module_path`` only. A repository may hold a
folder named after a route placeholder, such as ``{id}`` or ``{session_id}``.
A brace pair that holds nothing but such a name is not code. Every other
brace, and every brace in any other string, is still treated as code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import stat
import sys
from pathlib import Path

VERIFIER_VERSION = "0.2.0"
SCHEMA_VERSION = "0.1.0"
SCHEMA_VERSION_V2 = "0.2.0"

EXIT_OK = 0
EXIT_VERIFY_FAIL = 2
EXIT_CONFIG_ERROR = 3

UNKNOWN_KEY = "<unknown_key>"

# Exact key sets, kept in parity with schemas/firmsafe-summary.schema.json.
ROOT_KEYS = frozenset(
    {
        "schema_version",
        "generated_at_utc",
        "window_days",
        "policy_mode",
        "privacy_policy",
        "repo_overview",
        "critical_path_modules",
    }
)
PRIVACY_POLICY_KEYS = frozenset({"min_contributors_k", "min_large_prs_n", "contributor_window_days"})
REPO_OVERVIEW_KEYS = frozenset(
    {"total_merged_prs_analyzed", "bots_and_excluded_prs_skipped", "critical_path_merged_prs", "critical_path_pr_share_pct"}
)
MODULE_BASES = frozenset({"COGNITIVE_MD", "CODEOWNERS", "BRANCH_RULE", "FILE_TREE", "KEYWORD"})
SUPPRESSED_MODULE_KEYS = frozenset({"module_path", "status", "basis"})
REPORTED_MODULE_KEYS = frozenset(
    {
        "module_path",
        "status",
        "basis",
        "large_critical_path_pr_count",
        "folded_duplicate_pr_count",
        "zero_comment_approval_rate",
        "fast_uncommented_approval_rate",
        "median_last_push_to_approval_min",
        "post_first_review_commit_ratio",
        "risk_flag",
    }
)
ANY_MODULE_KEYS = SUPPRESSED_MODULE_KEYS | REPORTED_MODULE_KEYS

MODULE_STATUSES = frozenset({"REPORTED", "SUPPRESSED_K_ANONYMITY", "SUPPRESSED_LOW_SAMPLE"})
RISK_FLAGS = frozenset(
    {"HIGH_REVIEW_COMPRESSION", "MODERATE_REVIEW_COMPRESSION", "HEALTHY_OVERSIGHT"}
)

# The exact pattern string from schemas/firmsafe-summary.schema.json.
MODULE_PATH_PATTERN = re.compile(r"^(?!/)(?!.*/$)(?!.*//)(?!.*[*?\r\n]).+$")
GENERATED_AT_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

# Fixed rule IDs (the only text ever printed about a failure).
RULE_CONTROL_CHAR = "RULE_CONTROL_CHAR"
RULE_FORBIDDEN_EMAIL = "RULE_FORBIDDEN_EMAIL"
RULE_FORBIDDEN_HANDLE = "RULE_FORBIDDEN_HANDLE"
RULE_FORBIDDEN_HEX_DIGEST = "RULE_FORBIDDEN_HEX_DIGEST"
RULE_FORBIDDEN_DIFF_OR_CODE = "RULE_FORBIDDEN_DIFF_OR_CODE"
RULE_JSON_PARSE = "RULE_JSON_PARSE"
RULE_SCHEMA_KEYS = "RULE_SCHEMA_KEYS"
RULE_SCHEMA_TYPE = "RULE_SCHEMA_TYPE"
RULE_SCHEMA_VALUE = "RULE_SCHEMA_VALUE"
RULE_FORBIDDEN_SECRET = "RULE_FORBIDDEN_SECRET"
RULE_FORBIDDEN_KEY = "RULE_FORBIDDEN_KEY"

_SECRET_VALUE_RE = re.compile(r"(?:AKIA|ghp_|glpat-|sk_live_|-----BEGIN)")

_FORBIDDEN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (RULE_CONTROL_CHAR, re.compile(r"[\r\n]")),
    (RULE_FORBIDDEN_EMAIL, re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    (RULE_FORBIDDEN_HANDLE, re.compile(r"(?:^|\s)@[A-Za-z0-9_-]{2,}")),
    (
        RULE_FORBIDDEN_HEX_DIGEST,
        re.compile(r"(?:^|[^0-9a-fA-F])(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?:$|[^0-9a-fA-F])"),
    ),
    (
        RULE_FORBIDDEN_DIFF_OR_CODE,
        re.compile(
            r"(?:@@ |^\+\+\+ |^--- |diff --git|\bdef\s+\w+\s*\(|\bfunction\s+\w*\s*\(|"
            r"\bclass\s+\w+[\s:(]|\bSELECT\s+.+\s+FROM\b|[{};])",
            re.MULTILINE,
        ),
    ),
)

# --- Route placeholders in a module path -------------------------------------
#
# A module path may hold a placeholder such as ``{id}`` or ``{session_id}``:
# one brace pair around 1 to 64 letters, digits, ``_``, ``.`` or ``-``. For a
# module path, and only there, such a pair does not count as code. Every rule
# then runs on three texts: the path as it is, the path with its placeholders
# taken out, and the path with each placeholder replaced by its name. Only the
# path as it is may hold the braces of a placeholder. So a brace that is not
# part of a placeholder (empty, nested, spaced, quoted, or holding other
# characters) still fails, and no marker, digest, address or handle can hide
# behind, inside or across a placeholder.

_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z0-9_.-]{1,64})\}")
# The parent of a module_path value: a direct element of the modules array.
_MODULE_PARENT_RE = re.compile(r"\$\.critical_path_modules\[\d+\]")
# RULE_FORBIDDEN_DIFF_OR_CODE for a module path: every marker, without the bare brace.
_MODULE_PATH_CODE_RE = re.compile(
    r"(?:@@ |^\+\+\+ |^--- |diff --git|\bdef\s+\w+\s*\(|\bfunction\s+\w*\s*\(|"
    r"\bclass\s+\w+[\s:(]|\bSELECT\s+.+\s+FROM\b|;)",
    re.MULTILINE,
)


class VerificationFailure(Exception):
    """A failed check. Carries only a fixed rule ID and a sanitized path."""

    __slots__ = ("rule", "path")

    def __init__(self, rule: str, path: str) -> None:
        if not re.fullmatch(r"RULE_[A-Z_]+", rule):
            raise TypeError("invalid rule id")
        self.rule = rule
        self.path = path
        super().__init__(f"rule={rule} path={path}")


class _Reject(Exception):
    """Internal signal raised while parsing JSON."""


def _join(path: str, key: object, allowed: frozenset[str] | None) -> str:
    """Extend a path with a key name, or with the unknown-key marker.

    A key name is echoed only when it is one of the documented keys that may
    appear at that location. Anything else, including a key chosen by an
    attacker, becomes ``<unknown_key>``.
    """
    if isinstance(key, str) and allowed is not None and key in allowed:
        return f"{path}.{key}"
    return f"{path}.{UNKNOWN_KEY}"


def _parse(data: bytes) -> object:
    def _no_constant(name: str) -> None:
        raise _Reject(name)

    def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        seen: set[str] = set()
        for key, value in pairs:
            if key in seen:
                raise _Reject("duplicate key")
            seen.add(key)
            out[key] = value
        return out

    try:
        return json.loads(
            data.decode("utf-8"),
            parse_constant=_no_constant,
            object_pairs_hook=_pairs,
        )
    except (_Reject, UnicodeDecodeError, ValueError):
        raise VerificationFailure(RULE_JSON_PARSE, "$") from None


# Key sets one level below a parent key, used only to build readable paths.
_CHILD_KEYS: dict[tuple[frozenset[str], str], frozenset[str]] = {
    (ROOT_KEYS, "privacy_policy"): PRIVACY_POLICY_KEYS,
    (ROOT_KEYS, "repo_overview"): REPO_OVERVIEW_KEYS,
    (ROOT_KEYS, "critical_path_modules"): ANY_MODULE_KEYS,
}


def _scan_strings(
    node: object, path: str, allowed: frozenset[str] | None, placeholder_allowed: bool = False
) -> None:
    """Check every string key and value for identifiers, diffs and code.

    ``placeholder_allowed`` is True only for the value of ``module_path`` in
    one module object. A dict, a list or a key never inherits it.
    """
    if isinstance(node, dict):
        for key, value in node.items():
            key_path = _join(path, key, allowed)
            _check_string(str(key), key_path, is_key=True)
            child: frozenset[str] | None = None
            if isinstance(key, str) and allowed is not None:
                child = _CHILD_KEYS.get((allowed, key))
            # The parent path must be one module exactly.
            value_allows_placeholder = (
                isinstance(key, str)
                and key == "module_path"
                and allowed is ANY_MODULE_KEYS
                and _MODULE_PARENT_RE.fullmatch(path) is not None
            )
            _scan_strings(value, key_path, child, value_allows_placeholder)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _scan_strings(value, f"{path}[{index}]", allowed)
    elif isinstance(node, str):
        _check_string(node, path, placeholder_allowed)


def _check_string(
    text: str, path: str, placeholder_allowed: bool = False, is_key: bool = False
) -> None:
    """Fail on the first forbidden rule. A module path may hold route placeholders.

    For such a path every rule runs on three texts: the path as it is, the path
    with its placeholders taken out, and the path with each placeholder replaced
    by its name. Only in the path as it is do the braces of a placeholder not
    count as code, so nothing forbidden can hide behind or inside a placeholder.
    """
    if not placeholder_allowed:
        for rule, pattern in _FORBIDDEN_RULES:
            if pattern.search(text):
                raise VerificationFailure(rule, path)
        if not is_key and _SECRET_VALUE_RE.search(text):
            raise VerificationFailure(RULE_FORBIDDEN_SECRET, path)
        return
    without_placeholders = _PLACEHOLDER_RE.sub("", text)
    names_only = _PLACEHOLDER_RE.sub(lambda match: match.group(1), text)
    for rule, pattern in _FORBIDDEN_RULES:
        if rule == RULE_FORBIDDEN_DIFF_OR_CODE:
            # The path as it is is checked against every marker but the bare
            # brace. The other two texts hold no placeholder, so in them every
            # marker and any brace at all counts.
            forbidden = (
                _MODULE_PATH_CODE_RE.search(text)
                or pattern.search(without_placeholders)
                or pattern.search(names_only)
            )
        else:
            forbidden = (
                pattern.search(text)
                or pattern.search(without_placeholders)
                or pattern.search(names_only)
            )
        if forbidden:
            raise VerificationFailure(rule, path)
    if not is_key and _SECRET_VALUE_RE.search(text):
        raise VerificationFailure(RULE_FORBIDDEN_SECRET, path)


def _is_int(value: object) -> bool:
    # bool is a subclass of int; true/false must never pass as an integer.
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):  # integers are always finite, however large
        return True
    return isinstance(value, float) and math.isfinite(value)


def _expect_dict(value: object, path: str) -> dict:
    if not isinstance(value, dict):
        raise VerificationFailure(RULE_SCHEMA_TYPE, path)
    return value


def _expect_keys(obj: dict, allowed: frozenset[str], path: str, printable: frozenset[str] | None = None) -> None:
    for key in obj:
        if key not in allowed:
            raise VerificationFailure(RULE_SCHEMA_KEYS, _join(path, key, printable or allowed))
    for key in sorted(allowed):
        if key not in obj:
            raise VerificationFailure(RULE_SCHEMA_KEYS, f"{path}.{key}")


def _expect_int(value: object, path: str, minimum: int | None = None, maximum: int | None = None) -> None:
    if not _is_int(value):
        raise VerificationFailure(RULE_SCHEMA_TYPE, path)
    if minimum is not None and value < minimum:
        raise VerificationFailure(RULE_SCHEMA_VALUE, path)
    if maximum is not None and value > maximum:
        raise VerificationFailure(RULE_SCHEMA_VALUE, path)


def _expect_number(value: object, path: str, minimum: float, maximum: float) -> None:
    if not _is_number(value):
        raise VerificationFailure(RULE_SCHEMA_TYPE, path)
    if not minimum <= value <= maximum:
        raise VerificationFailure(RULE_SCHEMA_VALUE, path)


def _check_module_path(value: object, path: str) -> None:
    if not isinstance(value, str):
        raise VerificationFailure(RULE_SCHEMA_TYPE, path)
    if not 1 <= len(value) <= 256:
        raise VerificationFailure(RULE_SCHEMA_VALUE, path)
    if not MODULE_PATH_PATTERN.fullmatch(value):
        raise VerificationFailure(RULE_SCHEMA_VALUE, path)


def _check_module(module: object, index: int) -> None:
    path = f"$.critical_path_modules[{index}]"
    obj = _expect_dict(module, path)
    if "status" not in obj:
        raise VerificationFailure(RULE_SCHEMA_KEYS, f"{path}.status")
    status = obj.get("status")
    if isinstance(status, str) and status in ("SUPPRESSED_K_ANONYMITY", "SUPPRESSED_LOW_SAMPLE"):
        allowed = SUPPRESSED_MODULE_KEYS
    elif status == "REPORTED":
        allowed = REPORTED_MODULE_KEYS
    else:
        # Unknown status: still check keys first so a leak is reported by location.
        for key in obj:
            if key not in ANY_MODULE_KEYS:
                raise VerificationFailure(RULE_SCHEMA_KEYS, _join(path, key, ANY_MODULE_KEYS))
        raise VerificationFailure(RULE_SCHEMA_VALUE, f"{path}.status")
    # A documented key in the wrong kind of module is named; anything else stays unknown.
    _expect_keys(obj, allowed, path, printable=ANY_MODULE_KEYS)
    _check_module_path(obj["module_path"], f"{path}.module_path")
    if not isinstance(obj["basis"], str) or obj["basis"] not in MODULE_BASES:
        raise VerificationFailure(RULE_SCHEMA_VALUE, f"{path}.basis")
    if allowed is SUPPRESSED_MODULE_KEYS:
        return

    _expect_int(obj["large_critical_path_pr_count"], f"{path}.large_critical_path_pr_count", minimum=3)
    _expect_int(obj["folded_duplicate_pr_count"], f"{path}.folded_duplicate_pr_count", minimum=0)
    _expect_number(obj["zero_comment_approval_rate"], f"{path}.zero_comment_approval_rate", 0.0, 1.0)
    _expect_number(obj["fast_uncommented_approval_rate"], f"{path}.fast_uncommented_approval_rate", 0.0, 1.0)
    _expect_number(obj["post_first_review_commit_ratio"], f"{path}.post_first_review_commit_ratio", 0.0, 1.0)
    median = obj["median_last_push_to_approval_min"]
    if median is not None:
        _expect_number(median, f"{path}.median_last_push_to_approval_min", 0.0, math.inf)
    if not isinstance(obj["risk_flag"], str) or obj["risk_flag"] not in RISK_FLAGS:
        raise VerificationFailure(RULE_SCHEMA_VALUE, f"{path}.risk_flag")


def _check_structure(data: object) -> None:
    root = _expect_dict(data, "$")
    _expect_keys(root, ROOT_KEYS, "$")

    if not isinstance(root["schema_version"], str) or root["schema_version"] != SCHEMA_VERSION:
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.schema_version")
    stamp = root["generated_at_utc"]
    if not isinstance(stamp, str) or not GENERATED_AT_PATTERN.fullmatch(stamp):
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.generated_at_utc")
    _expect_int(root["window_days"], "$.window_days", minimum=1, maximum=366)
    if not isinstance(root["policy_mode"], str) or root["policy_mode"] not in ("explicit", "heuristic"):
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.policy_mode")

    privacy = _expect_dict(root["privacy_policy"], "$.privacy_policy")
    _expect_keys(privacy, PRIVACY_POLICY_KEYS, "$.privacy_policy")
    _expect_int(privacy["min_contributors_k"], "$.privacy_policy.min_contributors_k", minimum=3)
    _expect_int(privacy["min_large_prs_n"], "$.privacy_policy.min_large_prs_n", minimum=3)
    _expect_int(
        privacy["contributor_window_days"],
        "$.privacy_policy.contributor_window_days",
        minimum=90,
    )

    overview = _expect_dict(root["repo_overview"], "$.repo_overview")
    _expect_keys(overview, REPO_OVERVIEW_KEYS, "$.repo_overview")
    _expect_int(overview["total_merged_prs_analyzed"], "$.repo_overview.total_merged_prs_analyzed", minimum=0)
    _expect_int(overview["bots_and_excluded_prs_skipped"], "$.repo_overview.bots_and_excluded_prs_skipped", minimum=0)
    _expect_int(overview["critical_path_merged_prs"], "$.repo_overview.critical_path_merged_prs", minimum=0)

    share = overview["critical_path_pr_share_pct"]
    _expect_number(share, "$.repo_overview.critical_path_pr_share_pct", 0.0, 100.0)

    modules = root["critical_path_modules"]
    if not isinstance(modules, list):
        raise VerificationFailure(RULE_SCHEMA_TYPE, "$.critical_path_modules")
    for index, module in enumerate(modules):
        _check_module(module, index)


# --- v0.2.0 export -----------------------------------------------------------

V2_ROOT_KEYS = frozenset(
    {
        "schema_version",
        "generated_at_utc",
        "scanner_version",
        "vcs_provider",
        "run_type",
        "mode",
        "policy_mode",
        "policy_sha256",
        "frameworks_active",
        "privacy_policy",
        "lanes",
    }
)
V2_PRIVACY_POLICY_KEYS = frozenset(
    {
        "source_code_persisted",
        "llm_egress_target",
        "min_contributors_k",
        "min_large_prs_n",
        "contributor_window_days",
    }
)
V2_LANES_KEYS = frozenset({"safe_compliance", "yours_ip_hygiene", "oversight"})
V2_SAFE_KEYS = frozenset(
    {
        "status",
        "files_triaged",
        "files_evaluated_by_llm",
        "llm_calls_made",
        "finding_counts",
        "findings",
    }
)
V2_SAFE_COUNT_KEYS = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
V2_SAFE_FINDING_KEYS = frozenset(
    {
        "finding_id",
        "control_id",
        "signal_category",
        "severity",
        "confidence",
        "module_path",
        "file_path",
        "line_number",
        "framework_clauses",
        "deal_consequence_tag",
    }
)
V2_YOURS_KEYS = frozenset(
    {"status", "manifests_scanned", "sbom_used", "finding_counts", "findings"}
)
V2_YOURS_COUNT_KEYS = frozenset(
    {"COPYLEFT_DENY", "COPYLEFT_WARN", "UNKNOWN_LICENSE", "SOURCE_MAP"}
)
V2_YOURS_FINDING_KEYS = frozenset(
    {
        "rule_id",
        "severity",
        "manifest_path",
        "package_name",
        "package_version",
        "spdx_id",
        "deal_consequence_tag",
    }
)
V2_OVERSIGHT_KEYS = frozenset(
    {"status", "window_days", "repo_overview", "critical_path_modules", "diligence_continuity"}
)
V2_SUPPRESSED_MODULE_KEYS = frozenset({"module_path", "status", "basis"})
V2_REPORTED_MODULE_REQUIRED = frozenset(
    {
        "module_path",
        "status",
        "basis",
        "large_critical_path_pr_count",
        "folded_duplicate_pr_count",
        "zero_comment_approval_rate",
        "fast_uncommented_approval_rate",
        "median_last_push_to_approval_min",
        "post_first_review_commit_ratio",
        "risk_flag",
    }
)
V2_REPORTED_MODULE_KEYS = V2_REPORTED_MODULE_REQUIRED | frozenset(
    {"drift_delta", "concentration_risk"}
)
V2_ANY_MODULE_KEYS = V2_SUPPRESSED_MODULE_KEYS | V2_REPORTED_MODULE_KEYS
V2_DRIFT_KEYS = frozenset(
    {"zero_comment_approval_rate_delta", "median_approval_min_delta", "direction"}
)
V2_CONTINUITY_KEYS = frozenset(
    {
        "single_maintainer_module_count",
        "unowned_critical_path_module_count",
        "modules_by_concentration_bucket",
    }
)
V2_BUCKET_KEYS = frozenset({"under_50_pct", "50_to_79_pct", "80_pct_or_more"})

V2_FRAMEWORKS = frozenset({"ISO_27001_2022", "SOC_2", "GDPR", "DORA", "EU_AI_ACT"})
V2_SAFE_STATUSES = frozenset({"COMPLETED", "NO_CONTROL_SIGNALS", "DISABLED", "NO_PROVIDER", "FAILED"})
V2_YOURS_RULE_IDS = frozenset(
    {"COPYLEFT_DENY", "COPYLEFT_WARN", "UNKNOWN_LICENSE", "EXPOSED_SOURCE_MAP_CONFIG"}
)
V2_DIRECTIONS = frozenset({"IMPROVING", "STABLE", "DEGRADING"})
V2_CONCENTRATION = frozenset({"HEALTHY", "MODERATE_CONCENTRATION"})
V2_FORBIDDEN_KEYS = frozenset(
    {
        "patch",
        "diff",
        "raw_url",
        "source",
        "snippet",
        "code",
        "rationale",
        "author",
        "username",
        "reviewer",
        "email",
        "commit_sha",
        "commit_hash",
        "pr_number",
        "mr_iid",
        "title",
        "body",
    }
)
V2_SCANNER_VERSION_PATTERN = re.compile(r"^\d+\.\d+\.\d+$")
V2_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
V2_SCOPED_PACKAGE_PATTERN = re.compile(r"^@[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
V2_MODULE_PARENT_RE = re.compile(r"\$\.lanes\.oversight\.critical_path_modules\[\d+\]")
V2_SAFE_FINDING_PARENT_RE = re.compile(r"\$\.lanes\.safe_compliance\.findings\[\d+\]")
V2_YOURS_FINDING_PARENT_RE = re.compile(r"\$\.lanes\.yours_ip_hygiene\.findings\[\d+\]")

_V2_CODE_RE = re.compile(
    r"(?:@@ |^\+\+\+ |^--- |diff --git|\bdef\s+|\bfunction\s+|"
    r"\bclass\s+\w+[\s:(]|\bSELECT\s+|\bimport\s+|[{};])",
    re.MULTILINE,
)
_V2_MODULE_PATH_CODE_RE = re.compile(
    r"(?:@@ |^\+\+\+ |^--- |diff --git|\bdef\s+|\bfunction\s+|"
    r"\bclass\s+\w+[\s:(]|\bSELECT\s+|\bimport\s+|;)",
    re.MULTILINE,
)
_V2_FORBIDDEN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (RULE_CONTROL_CHAR, re.compile(r"[\r\n]")),
    (RULE_FORBIDDEN_EMAIL, re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    (RULE_FORBIDDEN_HANDLE, re.compile(r"(?:^|\s)@[A-Za-z0-9_-]{2,}")),
    (
        RULE_FORBIDDEN_HEX_DIGEST,
        re.compile(r"(?:^|[^0-9a-fA-F])(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?:$|[^0-9a-fA-F])"),
    ),
    (RULE_FORBIDDEN_DIFF_OR_CODE, _V2_CODE_RE),
)

_CHILD_KEYS_V2: dict[tuple[frozenset[str], str], frozenset[str]] = {
    (V2_ROOT_KEYS, "privacy_policy"): V2_PRIVACY_POLICY_KEYS,
    (V2_ROOT_KEYS, "lanes"): V2_LANES_KEYS,
    (V2_LANES_KEYS, "safe_compliance"): V2_SAFE_KEYS,
    (V2_LANES_KEYS, "yours_ip_hygiene"): V2_YOURS_KEYS,
    (V2_LANES_KEYS, "oversight"): V2_OVERSIGHT_KEYS,
    (V2_SAFE_KEYS, "finding_counts"): V2_SAFE_COUNT_KEYS,
    (V2_SAFE_KEYS, "findings"): V2_SAFE_FINDING_KEYS,
    (V2_YOURS_KEYS, "finding_counts"): V2_YOURS_COUNT_KEYS,
    (V2_YOURS_KEYS, "findings"): V2_YOURS_FINDING_KEYS,
    (V2_OVERSIGHT_KEYS, "repo_overview"): REPO_OVERVIEW_KEYS,
    (V2_OVERSIGHT_KEYS, "critical_path_modules"): V2_ANY_MODULE_KEYS,
    (V2_OVERSIGHT_KEYS, "diligence_continuity"): V2_CONTINUITY_KEYS,
    (V2_ANY_MODULE_KEYS, "drift_delta"): V2_DRIFT_KEYS,
    (V2_CONTINUITY_KEYS, "modules_by_concentration_bucket"): V2_BUCKET_KEYS,
}


def _check_string_v2(
    text: str,
    path: str,
    *,
    is_key: bool = False,
    placeholder_allowed: bool = False,
    allow_handle: bool = False,
    allow_hex: bool = False,
) -> None:
    if not placeholder_allowed:
        for rule, pattern in _V2_FORBIDDEN_RULES:
            if rule == RULE_FORBIDDEN_HANDLE and allow_handle:
                continue
            if rule == RULE_FORBIDDEN_HEX_DIGEST and allow_hex:
                continue
            if pattern.search(text):
                raise VerificationFailure(rule, path)
        if not is_key and _SECRET_VALUE_RE.search(text):
            raise VerificationFailure(RULE_FORBIDDEN_SECRET, path)
        return
    without_placeholders = _PLACEHOLDER_RE.sub("", text)
    names_only = _PLACEHOLDER_RE.sub(lambda match: match.group(1), text)
    for rule, pattern in _V2_FORBIDDEN_RULES:
        if rule == RULE_FORBIDDEN_HANDLE and allow_handle:
            continue
        if rule == RULE_FORBIDDEN_HEX_DIGEST and allow_hex:
            continue
        if rule == RULE_FORBIDDEN_DIFF_OR_CODE:
            forbidden = (
                _V2_MODULE_PATH_CODE_RE.search(text)
                or pattern.search(without_placeholders)
                or pattern.search(names_only)
            )
        else:
            forbidden = (
                pattern.search(text)
                or pattern.search(without_placeholders)
                or pattern.search(names_only)
            )
        if forbidden:
            raise VerificationFailure(rule, path)
    if not is_key and (
        _SECRET_VALUE_RE.search(text)
        or _SECRET_VALUE_RE.search(without_placeholders)
        or _SECRET_VALUE_RE.search(names_only)
    ):
        raise VerificationFailure(RULE_FORBIDDEN_SECRET, path)


def _scan_strings_v2(
    node: object,
    path: str,
    allowed: frozenset[str] | None,
    *,
    placeholder_allowed: bool = False,
    allow_handle: bool = False,
    allow_hex: bool = False,
    scoped_package_allowed: bool = False,
) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            key_path = _join(path, key, allowed)
            if isinstance(key, str) and key.lower() in V2_FORBIDDEN_KEYS:
                raise VerificationFailure(RULE_FORBIDDEN_KEY, key_path)
            _check_string_v2(str(key), key_path, is_key=True)
            child: frozenset[str] | None = None
            if isinstance(key, str) and allowed is not None:
                child = _CHILD_KEYS_V2.get((allowed, key))
            module_field = (
                isinstance(key, str)
                and key == "module_path"
                and allowed is V2_ANY_MODULE_KEYS
                and V2_MODULE_PARENT_RE.fullmatch(path) is not None
            )
            hex_field = (
                isinstance(key, str)
                and (
                    (allowed is V2_ROOT_KEYS and key == "policy_sha256")
                    or (
                        allowed is V2_SAFE_FINDING_KEYS
                        and key == "finding_id"
                        and V2_SAFE_FINDING_PARENT_RE.fullmatch(path) is not None
                    )
                )
            )
            scoped_field = (
                isinstance(key, str)
                and key == "package_name"
                and allowed is V2_YOURS_FINDING_KEYS
                and V2_YOURS_FINDING_PARENT_RE.fullmatch(path) is not None
            )
            _scan_strings_v2(
                value,
                key_path,
                child,
                placeholder_allowed=module_field,
                allow_handle=module_field,
                allow_hex=hex_field,
                scoped_package_allowed=scoped_field,
            )
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _scan_strings_v2(value, f"{path}[{index}]", allowed)
    elif isinstance(node, str):
        effective_handle = allow_handle or (
            scoped_package_allowed and V2_SCOPED_PACKAGE_PATTERN.fullmatch(node) is not None
        )
        _check_string_v2(
            node,
            path,
            placeholder_allowed=placeholder_allowed,
            allow_handle=effective_handle,
            allow_hex=allow_hex,
        )


def _expect_keys_optional(
    obj: dict,
    required: frozenset[str],
    allowed: frozenset[str],
    path: str,
    printable: frozenset[str] | None = None,
) -> None:
    for key in obj:
        if key not in allowed:
            raise VerificationFailure(RULE_SCHEMA_KEYS, _join(path, key, printable or allowed))
    for key in sorted(required):
        if key not in obj:
            raise VerificationFailure(RULE_SCHEMA_KEYS, f"{path}.{key}")


def _expect_text(value: object, path: str, maximum: int = 512) -> str:
    if not isinstance(value, str):
        raise VerificationFailure(RULE_SCHEMA_TYPE, path)
    if not 1 <= len(value) <= maximum:
        raise VerificationFailure(RULE_SCHEMA_VALUE, path)
    return value


def _check_plain_path(value: object, path: str, maximum: int = 512) -> None:
    if not isinstance(value, str):
        raise VerificationFailure(RULE_SCHEMA_TYPE, path)
    if not 1 <= len(value) <= maximum:
        raise VerificationFailure(RULE_SCHEMA_VALUE, path)
    if not MODULE_PATH_PATTERN.fullmatch(value):
        raise VerificationFailure(RULE_SCHEMA_VALUE, path)


def _check_v2_safe(data: object, path: str) -> None:
    obj = _expect_dict(data, path)
    _expect_keys(obj, V2_SAFE_KEYS, path)
    if not isinstance(obj["status"], str) or obj["status"] not in V2_SAFE_STATUSES:
        raise VerificationFailure(RULE_SCHEMA_VALUE, f"{path}.status")
    for name in ("files_triaged", "files_evaluated_by_llm", "llm_calls_made"):
        _expect_int(obj[name], f"{path}.{name}", minimum=0)
    counts = _expect_dict(obj["finding_counts"], f"{path}.finding_counts")
    _expect_keys(counts, V2_SAFE_COUNT_KEYS, f"{path}.finding_counts")
    for key in sorted(V2_SAFE_COUNT_KEYS):
        _expect_int(counts[key], f"{path}.finding_counts.{key}", minimum=0)
    findings = obj["findings"]
    if not isinstance(findings, list):
        raise VerificationFailure(RULE_SCHEMA_TYPE, f"{path}.findings")
    for index, finding in enumerate(findings):
        item_path = f"{path}.findings[{index}]"
        item = _expect_dict(finding, item_path)
        _expect_keys(item, V2_SAFE_FINDING_KEYS, item_path)
        finding_id = item["finding_id"]
        if not isinstance(finding_id, str) or not V2_SHA256_PATTERN.fullmatch(finding_id):
            raise VerificationFailure(RULE_SCHEMA_VALUE, f"{item_path}.finding_id")
        _expect_text(item["control_id"], f"{item_path}.control_id", 64)
        _expect_text(item["signal_category"], f"{item_path}.signal_category", 128)
        if not isinstance(item["severity"], str) or item["severity"] not in (
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
        ):
            raise VerificationFailure(RULE_SCHEMA_VALUE, f"{item_path}.severity")
        _expect_number(item["confidence"], f"{item_path}.confidence", 0.0, 1.0)
        _check_plain_path(item["module_path"], f"{item_path}.module_path", 256)
        _check_plain_path(item["file_path"], f"{item_path}.file_path", 512)
        _expect_int(item["line_number"], f"{item_path}.line_number", minimum=1)
        clauses = item["framework_clauses"]
        if not isinstance(clauses, list):
            raise VerificationFailure(RULE_SCHEMA_TYPE, f"{item_path}.framework_clauses")
        for clause_index, clause in enumerate(clauses):
            _expect_text(clause, f"{item_path}.framework_clauses[{clause_index}]", 128)
        _expect_text(item["deal_consequence_tag"], f"{item_path}.deal_consequence_tag", 128)


def _check_v2_yours(data: object, path: str) -> None:
    obj = _expect_dict(data, path)
    _expect_keys(obj, V2_YOURS_KEYS, path)
    if obj["status"] not in ("COMPLETED", "DISABLED"):
        raise VerificationFailure(RULE_SCHEMA_VALUE, f"{path}.status")
    _expect_int(obj["manifests_scanned"], f"{path}.manifests_scanned", minimum=0)
    if not isinstance(obj["sbom_used"], bool):
        raise VerificationFailure(RULE_SCHEMA_TYPE, f"{path}.sbom_used")
    counts = _expect_dict(obj["finding_counts"], f"{path}.finding_counts")
    _expect_keys(counts, V2_YOURS_COUNT_KEYS, f"{path}.finding_counts")
    for key in sorted(V2_YOURS_COUNT_KEYS):
        _expect_int(counts[key], f"{path}.finding_counts.{key}", minimum=0)
    findings = obj["findings"]
    if not isinstance(findings, list):
        raise VerificationFailure(RULE_SCHEMA_TYPE, f"{path}.findings")
    for index, finding in enumerate(findings):
        item_path = f"{path}.findings[{index}]"
        item = _expect_dict(finding, item_path)
        _expect_keys(item, V2_YOURS_FINDING_KEYS, item_path)
        if not isinstance(item["rule_id"], str) or item["rule_id"] not in V2_YOURS_RULE_IDS:
            raise VerificationFailure(RULE_SCHEMA_VALUE, f"{item_path}.rule_id")
        if not isinstance(item["severity"], str) or item["severity"] not in (
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
        ):
            raise VerificationFailure(RULE_SCHEMA_VALUE, f"{item_path}.severity")
        _check_plain_path(item["manifest_path"], f"{item_path}.manifest_path", 512)
        for name, maximum in (
            ("package_name", 256),
            ("package_version", 256),
            ("spdx_id", 128),
        ):
            value = item[name]
            if value is not None:
                _expect_text(value, f"{item_path}.{name}", maximum)
        _expect_text(item["deal_consequence_tag"], f"{item_path}.deal_consequence_tag", 128)


def _check_v2_module(module: object, index: int) -> None:
    path = f"$.lanes.oversight.critical_path_modules[{index}]"
    obj = _expect_dict(module, path)
    if "status" not in obj:
        raise VerificationFailure(RULE_SCHEMA_KEYS, f"{path}.status")
    status = obj.get("status")
    if isinstance(status, str) and status in ("SUPPRESSED_K_ANONYMITY", "SUPPRESSED_LOW_SAMPLE"):
        required = allowed = V2_SUPPRESSED_MODULE_KEYS
    elif status == "REPORTED":
        required = V2_REPORTED_MODULE_REQUIRED
        allowed = V2_REPORTED_MODULE_KEYS
    else:
        for key in obj:
            if key not in V2_ANY_MODULE_KEYS:
                raise VerificationFailure(RULE_SCHEMA_KEYS, _join(path, key, V2_ANY_MODULE_KEYS))
        raise VerificationFailure(RULE_SCHEMA_VALUE, f"{path}.status")
    _expect_keys_optional(obj, required, allowed, path, printable=V2_ANY_MODULE_KEYS)
    _check_plain_path(obj["module_path"], f"{path}.module_path", 256)
    if not isinstance(obj["basis"], str) or obj["basis"] not in MODULE_BASES:
        raise VerificationFailure(RULE_SCHEMA_VALUE, f"{path}.basis")
    if status != "REPORTED":
        return
    _expect_int(obj["large_critical_path_pr_count"], f"{path}.large_critical_path_pr_count", minimum=3)
    _expect_int(obj["folded_duplicate_pr_count"], f"{path}.folded_duplicate_pr_count", minimum=0)
    _expect_number(obj["zero_comment_approval_rate"], f"{path}.zero_comment_approval_rate", 0.0, 1.0)
    _expect_number(obj["fast_uncommented_approval_rate"], f"{path}.fast_uncommented_approval_rate", 0.0, 1.0)
    _expect_number(obj["post_first_review_commit_ratio"], f"{path}.post_first_review_commit_ratio", 0.0, 1.0)
    median = obj["median_last_push_to_approval_min"]
    if median is not None:
        _expect_number(median, f"{path}.median_last_push_to_approval_min", 0.0, math.inf)
    if not isinstance(obj["risk_flag"], str) or obj["risk_flag"] not in RISK_FLAGS:
        raise VerificationFailure(RULE_SCHEMA_VALUE, f"{path}.risk_flag")
    if "concentration_risk" in obj:
        value = obj["concentration_risk"]
        if not isinstance(value, str) or value not in V2_CONCENTRATION:
            raise VerificationFailure(RULE_SCHEMA_VALUE, f"{path}.concentration_risk")
    if obj.get("drift_delta") is not None:
        drift_path = f"{path}.drift_delta"
        drift = _expect_dict(obj["drift_delta"], drift_path)
        _expect_keys_optional(
            drift,
            frozenset({"zero_comment_approval_rate_delta", "direction"}),
            V2_DRIFT_KEYS,
            drift_path,
        )
        _expect_number(
            drift["zero_comment_approval_rate_delta"],
            f"{drift_path}.zero_comment_approval_rate_delta",
            -1.0,
            1.0,
        )
        if not isinstance(drift["direction"], str) or drift["direction"] not in V2_DIRECTIONS:
            raise VerificationFailure(RULE_SCHEMA_VALUE, f"{drift_path}.direction")
        if "median_approval_min_delta" in drift and drift["median_approval_min_delta"] is not None:
            if not _is_number(drift["median_approval_min_delta"]):
                raise VerificationFailure(RULE_SCHEMA_TYPE, f"{drift_path}.median_approval_min_delta")


def _check_v2_continuity(data: object, path: str) -> None:
    obj = _expect_dict(data, path)
    _expect_keys(obj, V2_CONTINUITY_KEYS, path)
    _expect_int(obj["single_maintainer_module_count"], f"{path}.single_maintainer_module_count", minimum=0)
    _expect_int(obj["unowned_critical_path_module_count"], f"{path}.unowned_critical_path_module_count", minimum=0)
    buckets = _expect_dict(obj["modules_by_concentration_bucket"], f"{path}.modules_by_concentration_bucket")
    _expect_keys(buckets, V2_BUCKET_KEYS, f"{path}.modules_by_concentration_bucket")
    for key in sorted(V2_BUCKET_KEYS):
        _expect_int(buckets[key], f"{path}.modules_by_concentration_bucket.{key}", minimum=0)


def _check_structure_v2(data: object) -> None:
    root = _expect_dict(data, "$")
    _expect_keys(root, V2_ROOT_KEYS, "$")
    if root["schema_version"] != SCHEMA_VERSION_V2:
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.schema_version")
    stamp = root["generated_at_utc"]
    if not isinstance(stamp, str) or not GENERATED_AT_PATTERN.fullmatch(stamp):
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.generated_at_utc")
    scanner = root["scanner_version"]
    if not isinstance(scanner, str) or not V2_SCANNER_VERSION_PATTERN.fullmatch(scanner):
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.scanner_version")
    if root["vcs_provider"] not in ("github", "gitlab"):
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.vcs_provider")
    if root["run_type"] not in ("scan", "pr_check", "local_diff"):
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.run_type")
    if root["mode"] not in ("internal", "diligence"):
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.mode")
    if root["policy_mode"] not in ("cognitive_md", "heuristic"):
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.policy_mode")
    policy_hash = root["policy_sha256"]
    if not isinstance(policy_hash, str) or not V2_SHA256_PATTERN.fullmatch(policy_hash):
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.policy_sha256")
    frameworks = root["frameworks_active"]
    if not isinstance(frameworks, list):
        raise VerificationFailure(RULE_SCHEMA_TYPE, "$.frameworks_active")
    seen_frameworks: set[str] = set()
    for index, framework in enumerate(frameworks):
        if not isinstance(framework, str) or framework not in V2_FRAMEWORKS:
            raise VerificationFailure(RULE_SCHEMA_VALUE, f"$.frameworks_active[{index}]")
        if framework in seen_frameworks:
            raise VerificationFailure(RULE_SCHEMA_VALUE, f"$.frameworks_active[{index}]")
        seen_frameworks.add(framework)

    privacy = _expect_dict(root["privacy_policy"], "$.privacy_policy")
    _expect_keys(privacy, V2_PRIVACY_POLICY_KEYS, "$.privacy_policy")
    if privacy["source_code_persisted"] is not False:
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.privacy_policy.source_code_persisted")
    _expect_text(privacy["llm_egress_target"], "$.privacy_policy.llm_egress_target", 128)
    _expect_int(privacy["min_contributors_k"], "$.privacy_policy.min_contributors_k", minimum=3)
    _expect_int(privacy["min_large_prs_n"], "$.privacy_policy.min_large_prs_n", minimum=3)
    _expect_int(privacy["contributor_window_days"], "$.privacy_policy.contributor_window_days", minimum=90)

    lanes = _expect_dict(root["lanes"], "$.lanes")
    _expect_keys(lanes, V2_LANES_KEYS, "$.lanes")
    _check_v2_safe(lanes["safe_compliance"], "$.lanes.safe_compliance")
    _check_v2_yours(lanes["yours_ip_hygiene"], "$.lanes.yours_ip_hygiene")
    oversight = _expect_dict(lanes["oversight"], "$.lanes.oversight")
    _expect_keys(oversight, V2_OVERSIGHT_KEYS, "$.lanes.oversight")
    if oversight["status"] not in ("COMPLETED", "DISABLED"):
        raise VerificationFailure(RULE_SCHEMA_VALUE, "$.lanes.oversight.status")
    _expect_int(oversight["window_days"], "$.lanes.oversight.window_days", minimum=1, maximum=366)
    overview = _expect_dict(oversight["repo_overview"], "$.lanes.oversight.repo_overview")
    _expect_keys(overview, REPO_OVERVIEW_KEYS, "$.lanes.oversight.repo_overview")
    _expect_int(overview["total_merged_prs_analyzed"], "$.lanes.oversight.repo_overview.total_merged_prs_analyzed", minimum=0)
    _expect_int(overview["bots_and_excluded_prs_skipped"], "$.lanes.oversight.repo_overview.bots_and_excluded_prs_skipped", minimum=0)
    _expect_int(overview["critical_path_merged_prs"], "$.lanes.oversight.repo_overview.critical_path_merged_prs", minimum=0)
    _expect_number(overview["critical_path_pr_share_pct"], "$.lanes.oversight.repo_overview.critical_path_pr_share_pct", 0.0, 100.0)
    modules = oversight["critical_path_modules"]
    if not isinstance(modules, list):
        raise VerificationFailure(RULE_SCHEMA_TYPE, "$.lanes.oversight.critical_path_modules")
    for index, module in enumerate(modules):
        _check_v2_module(module, index)
    continuity = oversight["diligence_continuity"]
    if root["mode"] == "internal":
        if continuity is not None:
            raise VerificationFailure(RULE_SCHEMA_VALUE, "$.lanes.oversight.diligence_continuity")
    else:
        if continuity is None:
            raise VerificationFailure(RULE_SCHEMA_VALUE, "$.lanes.oversight.diligence_continuity")
        _check_v2_continuity(continuity, "$.lanes.oversight.diligence_continuity")


def verify_json_bytes(data: bytes) -> str:
    """Verify an export. Return its SHA-256 digest or raise VerificationFailure."""
    if not isinstance(data, bytes):
        raise TypeError("export must be bytes")
    try:
        parsed = _parse(data)
        if isinstance(parsed, dict) and parsed.get("schema_version") == SCHEMA_VERSION_V2:
            if set(parsed) == ROOT_KEYS:
                # A version 0.1 export with only its version changed.
                raise VerificationFailure(RULE_SCHEMA_VALUE, "$.schema_version")
            _scan_strings_v2(parsed, "$", V2_ROOT_KEYS)
            _check_structure_v2(parsed)
        else:
            _scan_strings(parsed, "$", ROOT_KEYS)
            _check_structure(parsed)
    except RecursionError:
        # A pathologically nested document is malformed input, not a crash.
        raise VerificationFailure(RULE_JSON_PARSE, "$") from None
    return hashlib.sha256(data).hexdigest()


def verify_file(path: str | Path, keep_on_fail: bool = False) -> int:
    """Verify a file on disk and return the process exit code.

    On failure the file is removed unless ``keep_on_fail`` is set.
    """
    target = Path(path)
    try:
        data = target.read_bytes()
    except OSError:
        print("[FIRMSAFE-VERIFY-ERROR] export file could not be read", file=sys.stderr, flush=True)
        return EXIT_CONFIG_ERROR
    try:
        digest = verify_json_bytes(data)
    except VerificationFailure as failure:
        print(
            f"[FIRMSAFE-VERIFY-FAIL] rule={failure.rule} path={failure.path}",
            file=sys.stderr,
            flush=True,
        )
        if not keep_on_fail:
            try:
                info = target.lstat()
                regular_file = stat.S_ISREG(info.st_mode)
            except OSError:
                regular_file = False
            if regular_file:
                try:
                    target.unlink()
                except OSError:
                    print(
                        "[FIRMSAFE-VERIFY-ERROR] export file could not be removed",
                        file=sys.stderr,
                        flush=True,
                    )
        return EXIT_VERIFY_FAIL
    print(f"[FIRMSAFE-VERIFY-PASS] verifier={VERIFIER_VERSION} sha256={digest}", flush=True)
    return EXIT_OK


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on bad flags; firmsafe reserves 2 for a verification failure."""

    def error(self, message: str) -> None:  # type: ignore[override]
        # argparse's message repeats the offending argument; never print it.
        del message
        self.print_usage(sys.stderr)
        self.exit(EXIT_CONFIG_ERROR, "verify_export.py: error: invalid arguments, see --help\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="verify_export.py",
        description="Verify a firmsafe summary export. Standard library only.",
    )
    parser.add_argument("path", help="path to the firmsafe-summary.json file")
    parser.add_argument(
        "--keep-on-fail",
        action="store_true",
        help="do not delete the file when verification fails",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    return verify_file(args.path, keep_on_fail=args.keep_on_fail)


if __name__ == "__main__":
    raise SystemExit(main())
