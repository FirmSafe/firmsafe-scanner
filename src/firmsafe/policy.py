"""COGNITIVE.md parser, glob decision table and canonical ``module_path``.

This module is the only place that turns path patterns into matching rules
and files into critical code path modules. It never sees file contents.
"""

from __future__ import annotations

import dataclasses
import functools
import re
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from firmsafe.models import (
    BASIS_COGNITIVE_MD,
    BASIS_CODEOWNERS,
    BASIS_FILE_TREE,
    BASIS_KEYWORD,
    BASIS_BRANCH_RULE,
    DEFAULT_LANES,
    MAX_CONTEXT_NOTES_CHARS,
    CognitivePolicy,
    ExclusionsConfig,
    FileStat,
    OrgProfile,
    OversightConfig,
    PolicyConfigError,
    PrivacyConfig,
    SafeComplianceConfig,
    ThresholdsConfig,
    CriticalPathRule,
    YoursIPHygieneConfig,
    higher_confidence_basis,
)
from firmsafe.rules import load_spdx_policy_defaults

SPEC_VERSION = "0.1"
POLICY_SCHEMA_VERSION = "0.2.0"
ROOT_MODULE = "_root"
DEFAULT_WINDOW_DAYS = 90
MAX_POLICY_BYTES = 256 * 1024
MAX_YAML_DEPTH = 64

V2_ROOT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "mode",
        "policy_owner",
        "org_profile",
        "critical_paths",
        "exclusions",
        "oversight",
        "yours_ip_hygiene",
        "safe_compliance",
        "lanes",
    }
)
V2_ORG_PROFILE_KEYS: frozenset[str] = frozenset(
    {"region", "sector", "data_classes", "frameworks"}
)
V2_EXCLUSIONS_KEYS: frozenset[str] = frozenset({"bot_authors", "generated_and_lockfiles"})
V2_OVERSIGHT_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "window_days",
        "compare_previous_window",
        "large_pr_min_net_loc",
        "fast_approval_max_min",
        "min_contributors_k",
        "min_large_prs_n",
        "contributor_window_days",
    }
)
V2_YOURS_KEYS: frozenset[str] = frozenset(
    {"enabled", "copyleft_deny", "copyleft_warn", "check_source_maps"}
)
V2_SAFE_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "trigger_scope",
        "max_llm_files_per_pr",
        "max_diff_chars_per_file",
        "post_inline_comments",
        "block_on_severity",
        "comment_language",
    }
)
SAFE_LANES: frozenset[str] = frozenset({"oversight", "yours", "safe"})

DEFAULT_HEURISTIC_CRITICAL_PATH_PATTERNS: tuple[str, ...] = (
    "**/*auth*/**",
    "**/*billing*/**",
    "**/*payment*/**",
    "**/*ledger*/**",
    "**/*migration*/**",
    "**/*crypto*/**",
    "**/*security*/**",
    "**/*infra*/**",
    "**/*terraform*/**",
)

# The folder keywords match a folder name in any letter case, so `Payment`,
# `AUTH` and `billing` all match. Only ASCII letters change case; a letter
# that merely looks like an ASCII one does not.
KEYWORD_MATCH_FLAGS = re.IGNORECASE | re.ASCII

DEFAULT_GENERATED_AND_LOCKFILES: tuple[str, ...] = (
    "**/package-lock.json",
    "**/pnpm-lock.yaml",
    "**/yarn.lock",
    "**/poetry.lock",
    "**/uv.lock",
    "**/Cargo.lock",
    "**/go.sum",
    "**/*.pb.go",
    "**/*.generated.*",
    "**/*.min.js",
    "**/snapshots/**",
)


# --- A. Path normalization ---------------------------------------------------


def _normalize(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("path must be a string")
    if "\r" in raw or "\n" in raw:
        raise ValueError("path must not contain line breaks")
    if "\x00" in raw:
        raise ValueError("path must not contain NUL")
    path = raw.replace("\\", "/")
    while "//" in path:
        path = path.replace("//", "/")
    while path.startswith("./"):
        path = path[2:]
    return path.strip("/")


def normalize_posix_path(raw: str) -> str:
    """Normalize a repository-relative POSIX path. Raise PolicyConfigError."""
    try:
        path = _normalize(raw)
    except ValueError as exc:
        raise PolicyConfigError(str(exc)) from None
    if not path:
        raise PolicyConfigError("path pattern must not be empty")
    return path


# --- B. Glob decision table --------------------------------------------------


@functools.lru_cache(maxsize=1024)
def compile_glob(pattern: str, ignore_case: bool = False) -> re.Pattern[str]:
    """Compile a glob into an anchored regular expression (SPEC.md 4.4B).

    A pattern matches as it is written, unless ``ignore_case`` is set. Only
    the built-in folder keywords set it: a folder is then found whatever its
    letter case, and the module keeps the spelling of the repository.
    """
    if not isinstance(ignore_case, bool):
        raise PolicyConfigError("ignore_case must be true or false")
    normalized = normalize_posix_path(pattern)
    segments: list[str] = []
    for segment in normalized.split("/"):
        if segment == "**" and segments and segments[-1] == "**":
            continue  # collapse consecutive "**" segments
        segments.append(segment)

    for segment in segments:
        if "**" in segment and segment != "**":
            raise PolicyConfigError("a path segment may not mix '**' with other characters")

    if segments == ["**"]:
        return re.compile(r"^.+$", KEYWORD_MATCH_FLAGS if ignore_case else 0)

    parts: list[tuple[str, str]] = []
    for index, segment in enumerate(segments):
        if segment == "**":
            if index == 0:
                parts.append(("lead", "(?:.+/)?"))
            elif index == len(segments) - 1:
                parts.append(("tail", "/.+"))
            else:
                parts.append(("mid", "(?:/|/.+/)"))
        else:
            parts.append(("seg", _segment_regex(segment)))

    expr = ""
    previous = ""
    for kind, fragment in parts:
        if kind == "seg":
            if previous == "seg":
                expr += "/"
            expr += fragment
        elif kind == "mid":
            if previous != "seg":
                raise PolicyConfigError("'**' must be a whole path segment")
            expr += fragment
        elif kind == "tail":
            if previous != "seg":
                raise PolicyConfigError("'**' must be a whole path segment")
            expr += fragment
        else:  # lead
            expr += fragment
        previous = kind
    return re.compile(f"^{expr}$", KEYWORD_MATCH_FLAGS if ignore_case else 0)


def _segment_regex(segment: str) -> str:
    out: list[str] = []
    for char in segment:
        if char == "*":
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(char))
    return "".join(out)


def _has_wildcard(segment: str) -> bool:
    return "*" in segment or "?" in segment


def make_critical_path_rule(
    raw_pattern: str, basis: str = BASIS_COGNITIVE_MD, ignore_case: bool = False
) -> CriticalPathRule:
    """Build a CriticalPathRule with its static module prefix (SPEC.md 4.4C).

    Only directory segments count toward the prefix, so a ``module_path`` is
    always a directory. The last segment of a pattern names a file and is
    never part of the prefix. With ``ignore_case`` the pattern matches a path
    in any letter case; only the built-in folder keywords use it.
    """
    normalized = normalize_posix_path(raw_pattern)
    static: list[str] = []
    for segment in normalized.split("/")[:-1]:
        if _has_wildcard(segment):
            break
        static.append(segment)
    return CriticalPathRule(
        raw_pattern=normalized,
        static_prefix="/".join(static) if static else None,
        regex=compile_glob(normalized, ignore_case),
        basis=basis,
        ignore_case=ignore_case,
    )


@functools.lru_cache(maxsize=1024)
def _last_directory_group_regex(raw_pattern: str, ignore_case: bool) -> tuple[re.Pattern[str], int] | None:
    """Regex for the last run of plain directory segments in a wildcard-leading pattern.

    Runs are separated by ``**``: for ``**/a/**/b/c/**`` the last run is ``b/c``.
    """
    runs: list[list[str]] = [[]]
    for segment in raw_pattern.split("/")[:-1]:
        if segment == "**":
            if runs[-1]:
                runs.append([])
        else:
            runs[-1].append(segment)
    last = next((run for run in reversed(runs) if run), None)
    if not last:
        return None
    expression = "^" + "/".join(_segment_regex(segment) for segment in last) + "$"
    return re.compile(expression, KEYWORD_MATCH_FLAGS if ignore_case else 0), len(last)


def _module_from_file(rule: CriticalPathRule, filename: str) -> str:
    """Derive the module from the matched file when the pattern starts with a wildcard.

    With plain directory segments in the pattern, the module is the path up to
    and including the directories that match the pattern's last run of plain
    directory segments. A keyword rule (``**/*billing*/**``) takes the first
    folder whose name contains the keyword. A declared rule (``**/migrations/**``)
    takes the last place where the run matches, so
    ``migrations/foo/migrations/001.sql`` stays its own module. Without plain
    directory segments (``**``, ``**/*.sql``), the module is the file's own
    directory; a file in the repository root gives ``_root``.

    The directories are read as the repository spells them, so a rule that
    matches in any letter case still gives the module path as written.
    """
    directories = filename.split("/")[:-1]
    group = _last_directory_group_regex(rule.raw_pattern, rule.ignore_case)
    if group is not None:
        run_regex, width = group
        found = [
            index
            for index in range(width - 1, len(directories))
            if run_regex.fullmatch("/".join(directories[index - width + 1 : index + 1]))
        ]
        if found:
            first = rule.basis == BASIS_KEYWORD
            end = found[0] if first else found[-1]
            return "/".join(directories[: end + 1])
    return "/".join(directories) or ROOT_MODULE


def assign_rule(filename: str, rules: tuple[CriticalPathRule, ...]) -> CriticalPathRule | None:
    """Return the first rule that matches a file, or None when it is not a critical code path."""
    try:
        path = _normalize(filename)
    except ValueError:
        return None
    if not path:
        return None
    for rule in rules:
        if rule.regex.fullmatch(path):
            return rule
    return None


def module_for_rule(rule: CriticalPathRule, filename: str) -> str:
    """The module a matched file belongs to under ``rule`` (always a directory)."""
    if rule.static_prefix is not None:
        return rule.static_prefix
    return _module_from_file(rule, _normalize(filename))


def assign_module(filename: str, rules: tuple[CriticalPathRule, ...]) -> str | None:
    """Return the critical code path ``module_path`` for a file, or None when it is not one.

    The first matching rule decides, so specific patterns must be listed
    before broad ones.
    """
    rule = assign_rule(filename, rules)
    if rule is None:
        return None
    return module_for_rule(rule, filename)


def is_excluded(filename: str, exclusion_patterns: tuple[str, ...]) -> bool:
    """True when a file matches an exclusion. Exclusions run before critical code path matching."""
    try:
        path = _normalize(filename)
    except ValueError:
        return True
    if not path:
        return True
    return any(compile_glob(pattern).fullmatch(path) for pattern in exclusion_patterns)


def group_files_by_module(
    files: tuple[FileStat, ...], policy: CognitivePolicy
) -> dict[str, tuple[FileStat, ...]]:
    """Bucket a pull request's files into critical code path modules, applying exclusions first."""
    return {
        module: items for module, (items, _basis) in group_files_with_basis(files, policy).items()
    }


def group_files_with_basis(
    files: tuple[FileStat, ...], policy: CognitivePolicy
) -> dict[str, tuple[tuple[FileStat, ...], str]]:
    """Bucket files into modules and say which basis found each module.

    When rules of more than one basis feed the same module, the module is
    attributed to the best-founded one.
    """
    buckets: dict[str, list[FileStat]] = {}
    bases: dict[str, str] = {}
    exclusions = policy.exclusions.generated_and_lockfiles
    for item in files:
        if is_excluded(item.filename, exclusions):
            continue
        rule = assign_rule(item.filename, policy.critical_path_rules)
        if rule is None:
            continue
        module = module_for_rule(rule, item.filename)
        buckets.setdefault(module, []).append(item)
        known = bases.get(module)
        bases[module] = rule.basis if known is None else higher_confidence_basis(known, rule.basis)
    return {module: (tuple(items), bases[module]) for module, items in sorted(buckets.items())}



# --- No-setup discovery (heuristic mode only) --------------------------------
#
# Three bases find critical code paths without a COGNITIVE.md, in order of confidence:
# what the repository declares (CODEOWNERS, branch rules), what its file tree
# contains (workflows, Kubernetes and Helm folders, deployment files, migrations)
# and folder keywords.
# Nothing here reads a file's contents: CODEOWNERS and branch rules supply path
# patterns, the tree supplies paths only.

MAX_DECLARED_RULES = 500  # declared rules in total, across CODEOWNERS and branch rules
# Measuring declared paths against the tree is bounded: beyond this many file
# comparisons the remaining declared paths are treated as unmeasured and dropped.
MAX_DECLARED_COMPARISONS = 5_000_000
MAX_STRUCTURAL_RULES = 128  # whole folders
MAX_STRUCTURAL_FILE_RULES = 512  # single files
MAX_DECLARED_LINES = 2000
MAX_DECLARED_PATH_CHARS = 400
# Above these limits a response is treated as unavailable rather than trusted in part.
MAX_BRANCH_RULE_PATHS = 2000
MAX_TREE_ENTRIES = 100000  # GitHub's own limit for a recursive tree
MAX_TREE_PATH_CHARS = 1024

WORKFLOWS_DIRECTORY = ".github/workflows"

_CONTAINER_FILE = re.compile(
    r"^(?:Dockerfile(?:\.[^/]+)?|[^/]+\.Dockerfile|(?:docker-)?compose[^/]*\.ya?ml)$", re.IGNORECASE
)
_KUBERNETES_LOCATION = frozenset({"k8s", "kubernetes", "kube", "helm", "charts"})
_KUBERNETES_FILE = re.compile(r"^(?:kustomization|chart)\.ya?ml$", re.IGNORECASE)
_KUBERNETES_SUFFIX = re.compile(r"\.(?:k8s|kubernetes|minikube)\.(?:ya?ml|json)$", re.IGNORECASE)
_HELM_FILE = re.compile(r"^chart\.lock$", re.IGNORECASE)
_MIGRATION_FILE = re.compile(
    r"^(?:V\d+[._].+|\d{4,}[_-].+|(?:up|down))\.(?:sql|py|rb|js|ts|go|java|kt|scala|php|plsql|lua|sh|ya?ml|json)$",
    re.IGNORECASE | re.VERBOSE,
)
_MIGRATION_FILES_NEEDED = 2


def declared_pattern(raw: str) -> str | None:
    """Turn a CODEOWNERS or branch-rule path into a firmsafe pattern.

    Returns None for a path firmsafe cannot use. The bare ``*`` pattern is
    dropped: it names a default owner or a blanket restriction, not one
    critical path.
    """
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text or text.startswith("#") or "\r" in text or "\n" in text or "\x00" in text:
        return None
    is_directory = text.endswith("/")
    try:
        normalized = normalize_posix_path(text)
    except PolicyConfigError:
        return None
    if normalized in ("*", "**"):
        return None
    if is_directory and not normalized.endswith("/**"):
        normalized += "/**"
    return normalized


_EMAIL_RE = re.compile(r"[^/\s@]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _is_owner(token: str) -> bool:
    """An owner token is a team (``@name`` or ``@org/team``) or an email address.

    A path may contain ``@`` inside it, as an npm scope folder does
    (``packages/@acme/core/``), or start with one (``@acme/billing/``); those
    are paths. A token starting with ``@`` is a path only when it ends with
    a slash, because no owner is written that way.
    """
    if token.startswith("@"):
        return not token.endswith("/")
    if _EMAIL_RE.fullmatch(token):
        return True
    # A team may also be written as org/team without the leading "@".
    return bool(_TEAM_RE.fullmatch(token))


_TEAM_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def _rules_for_patterns(patterns, basis: str) -> tuple[CriticalPathRule, ...]:
    """Build rules from raw patterns, silently skipping the ones firmsafe cannot express."""
    rules: list[CriticalPathRule] = []
    seen: set[str] = set()
    for pattern in patterns:
        if isinstance(pattern, str) and len(pattern) > MAX_DECLARED_PATH_CHARS:
            continue  # too long to be a path
        candidate = declared_pattern(pattern)
        if candidate is None or candidate in seen:
            continue
        seen.add(candidate)
        try:
            rules.append(make_critical_path_rule(candidate, basis))
        except PolicyConfigError:
            continue
        if len(rules) >= MAX_DECLARED_RULES:
            break
    return tuple(rules)


def codeowners_patterns(text: str) -> tuple[str, ...]:
    """Read path patterns from a CODEOWNERS file.

    Each line is a path pattern followed by owners. The owners are dropped at
    once and are never returned, stored or written.
    """
    patterns: list[str] = []
    lines = text.splitlines()
    if len(lines) > MAX_DECLARED_LINES:
        return ()  # too much to trust: treat the whole file as absent
    tokens: list[str]
    for line in lines:
        # A "#" starts a comment, so nothing after it can be a path or an owner.
        tokens = line.split("#", 1)[0].split()
        if not tokens:
            continue
        if _is_owner(tokens[0]):
            continue  # an owner-only line names no path
        if not any(_is_owner(token) for token in tokens[1:]):
            continue  # a path needs an owner: a path followed by a comment or junk is not a rule
        if len(tokens[0]) > MAX_DECLARED_PATH_CHARS:
            return ()  # too much to trust: treat the whole file as absent
        patterns.append(tokens[0])
    return tuple(patterns)


def declared_rules_from_codeowners(text: str) -> tuple[CriticalPathRule, ...]:
    """Critical code path rules declared by a CODEOWNERS file."""
    return _rules_for_patterns(codeowners_patterns(text), BASIS_CODEOWNERS)


def branch_rule_paths(rules: object) -> tuple[str, ...]:
    """Read restricted file paths from a "rules for a branch" response."""
    paths: list[str] = []
    if not isinstance(rules, list):
        return ()
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("type") != "file_path_restriction":
            continue
        parameters = rule.get("parameters")
        restricted = parameters.get("restricted_file_paths") if isinstance(parameters, dict) else None
        if not isinstance(restricted, list):
            continue
        for item in restricted:
            if len(paths) >= MAX_BRANCH_RULE_PATHS:
                return ()  # too much to trust: treat the rule as absent
            if not isinstance(item, str):
                continue
            if len(item) > MAX_DECLARED_PATH_CHARS:
                return ()
            paths.append(item)
    return tuple(paths)


def declared_rules_from_branch_rules(rules: object) -> tuple[CriticalPathRule, ...]:
    """Critical code path rules declared by a branch rule that restricts file paths."""
    return _rules_for_patterns(branch_rule_paths(rules), BASIS_BRANCH_RULE)


def _is_yaml(path: str) -> bool:
    return path.lower().endswith((".yaml", ".yml", ".json"))


def _is_infrastructure_file(path: str) -> bool:
    """A deployment or infrastructure file that is a critical code path by itself: container images, Terraform, single manifests."""
    name = path.rsplit("/", 1)[-1].lower()
    if _CONTAINER_FILE.match(name):
        return True
    if name.endswith(".tf") or name.endswith(".tf.json"):
        return True
    return bool(_KUBERNETES_SUFFIX.search(name))


def _in_kubernetes_location(path: str) -> bool:
    return any(segment.lower() in _KUBERNETES_LOCATION for segment in path.split("/")[:-1])


def _is_kubernetes_folder_file(path: str) -> bool:
    """A file that marks the folder holding it as a Kubernetes or Helm folder."""
    name = path.rsplit("/", 1)[-1].lower()
    if _KUBERNETES_FILE.match(name) or _HELM_FILE.match(name):
        return True
    if not _in_kubernetes_location(path):
        return False
    return _is_yaml(name) or _is_infrastructure_file(path)


def _tree_within_limits(paths) -> bool:
    """True when a file tree is small enough to be trusted as a whole."""
    total = 0
    for path in paths:
        total += 1
        if total > MAX_TREE_ENTRIES or not isinstance(path, str) or len(path) > MAX_TREE_PATH_CHARS:
            return False
    return True


def _scan_tree(paths) -> tuple[set[str], Counter[str], list[str]] | None:
    """Classify file paths into whole folders, migration counts and single files.

    Returns None when the listing exceeds the limits; such a tree is not trusted.
    """
    folders: set[str] = set()
    migration_counts: Counter[str] = Counter()
    files: list[str] = []
    for count, raw in enumerate(paths):
        if count >= MAX_TREE_ENTRIES:
            return None
        if not isinstance(raw, str) or not raw or "\n" in raw:
            continue
        if len(raw) > MAX_TREE_PATH_CHARS:
            return None
        try:
            path = _normalize(raw)
        except ValueError:
            continue
        if not path:
            continue
        directory, _, name = path.rpartition("/")
        if path.startswith(WORKFLOWS_DIRECTORY + "/"):
            folders.add(WORKFLOWS_DIRECTORY)
        elif _is_kubernetes_folder_file(path):
            folders.add(directory)
        elif _is_infrastructure_file(path):
            files.append(path)
        elif _MIGRATION_FILE.match(name):
            migration_counts[directory] += 1
    # The repository root is never a whole-folder rule: it would make every file a critical code path.
    folders.discard("")
    return folders, migration_counts, files


def _shallowest_first(items) -> list[str]:
    return sorted(items, key=lambda item: (item.count("/"), item))


def structural_directories(paths) -> tuple[str, ...]:
    """Folders that are critical code paths as a whole: CI workflows, Kubernetes or Helm folders and migration folders.

    ``paths`` are file paths from the repository tree. The repository root is
    the empty string. A Kubernetes or Helm folder is the folder that holds a
    manifest; a migration folder holds at least two versioned migration files.
    The repository root is never a whole-folder rule, because that would make
    every file a critical code path. Nothing is guessed from folder names beyond the conventional Kubernetes
    and Helm locations. Shallowest folders come first.
    """
    scanned = _scan_tree(paths)
    if scanned is None:
        return ()
    folders, migration_counts, _files = scanned
    found = folders | {
        directory
        for directory, count in migration_counts.items()
        if count >= _MIGRATION_FILES_NEEDED and directory
    }
    return tuple(_shallowest_first(found)[:MAX_STRUCTURAL_RULES])


def structural_files(paths) -> tuple[str, ...]:
    """Deployment and infrastructure files that are critical code paths by themselves, not their folders."""
    scanned = _scan_tree(paths)
    if scanned is None:
        return ()
    _folders, _migrations, files = scanned
    return tuple(sorted(set(files))[:MAX_STRUCTURAL_FILE_RULES])


def structural_rules_from_tree(paths) -> tuple[CriticalPathRule, ...]:
    """Critical code path rules for what the file tree contains.

    Whole folders (CI workflows, Kubernetes or Helm folders, migration
    folders) become ``<folder>/**``; the repository root is never one. A Dockerfile, Compose file, Terraform
    file or single Kubernetes manifest becomes a rule for that one file, so
    it belongs to the module of the folder that contains it without making
    the rest of that folder a critical code path. Deeper paths match first.
    """
    # Whole folders and single files are matched together, deepest path first,
    # so a file inside a deeper folder wins over a whole-folder rule above it.
    # At equal depth a single file wins over a folder. A path is data, not a
    # pattern: any path firmsafe cannot express literally (wildcard
    # characters) is skipped, never interpreted.
    entries = [(d, "/**") for d in structural_directories(paths)] + [(f, "") for f in structural_files(paths)]
    # A folder sorts just below the files it directly holds, so a single file wins at equal depth.
    entries.sort(key=lambda entry: (-entry[0].count("/"), entry[0], entry[1]))
    rules: list[CriticalPathRule] = []
    for path, suffix in entries:
        if "*" in path or "?" in path or path == "":
            continue
        rules.append(make_critical_path_rule(path + suffix, BASIS_FILE_TREE))
    return tuple(rules)


def _covers_a_fifth(rule: CriticalPathRule, paths, total: int, by_root: dict[str, list[str]], budget: list[int]) -> bool:
    """True when the rule matches at least one fifth of the files.

    ``budget`` is a one-element list holding the remaining file comparisons.
    A rule whose folder is plain only looks at files under that folder.
    """
    needed = -(-total // 5)  # matches >= ceil(total / 5) is the same as 5 * matches >= total
    if rule.static_prefix is not None:
        candidates = by_root.get(rule.static_prefix.partition("/")[0], ())
        prefix: str | None = rule.static_prefix + "/"
    else:
        candidates = paths
        prefix = None
    count = 0
    for path in candidates:
        if budget[0] <= 0:
            raise _OutOfBudget
        budget[0] -= 1
        if prefix is not None and not path.startswith(prefix):
            continue
        if rule.regex.fullmatch(path):
            count += 1
            if count >= needed:
                return True
    return False


class _OutOfBudget(Exception):
    """Raised when measuring declared paths would exceed the comparison budget."""


def drop_broad_declared_rules(rules: tuple[CriticalPathRule, ...], tree_paths) -> tuple[CriticalPathRule, ...]:
    """Drop declared paths that are ownership defaults rather than critical paths.

    A declared path that covers one fifth or more of the files in the file
    tree is too broad to describe one critical area, so it is dropped.

    At most ``MAX_DECLARED_RULES`` paths are used, in the order they were
    declared. Measuring is bounded: when it would take more than
    ``MAX_DECLARED_COMPARISONS`` file comparisons, the paths not yet measured
    are dropped.
    """
    paths = tuple(tree_paths)
    total = len(paths)
    if total == 0:
        return ()
    by_root: dict[str, list[str]] = {}
    for path in paths:
        by_root.setdefault(path.partition("/")[0], []).append(path)
    budget = [MAX_DECLARED_COMPARISONS]
    kept: list[CriticalPathRule] = []
    for rule in rules[:MAX_DECLARED_RULES]:
        try:
            broad = _covers_a_fifth(rule, paths, total, by_root, budget)
        except _OutOfBudget:
            break  # unmeasured paths are not used
        if not broad:
            kept.append(rule)
    return tuple(kept)


def discovered_policy(
    policy: CognitivePolicy,
    codeowners_texts=(),
    branch_rules: object = None,
    tree_paths=(),
    tree_complete: bool = False,
) -> CognitivePolicy:
    """Widen a heuristic policy with what the repository declares and contains.

    Declared rules come first, then structural ones, then the folder-keyword
    rules, so the best-founded match decides each file's module. Both need a
    complete file tree: declared paths are measured against it, and a
    partial tree cannot show what a folder contains. Without one, neither
    signal is used and only the folder keywords remain.
    """
    if policy.policy_mode != "heuristic":
        return policy
    declared: list[CriticalPathRule] = []
    seen: set[str] = set()
    for text in codeowners_texts:
        for rule in declared_rules_from_codeowners(text):
            if rule.raw_pattern not in seen:
                seen.add(rule.raw_pattern)
                declared.append(rule)
    for rule in declared_rules_from_branch_rules(branch_rules):
        if rule.raw_pattern not in seen:
            seen.add(rule.raw_pattern)
            declared.append(rule)
    if not tree_complete or not _tree_within_limits(tree_paths):
        return policy
    return dataclasses.replace(
        policy,
        critical_path_rules=drop_broad_declared_rules(tuple(declared), tuple(tree_paths))
        + structural_rules_from_tree(tree_paths)
        + tuple(policy.critical_path_rules),
    )


# --- COGNITIVE.md parsing ----------------------------------------------------


class _NoAliasSafeLoader(yaml.SafeLoader):
    """PyYAML safe loader that refuses aliases and limits nesting depth."""

    def compose_node(self, parent: Any, index: Any) -> Any:  # type: ignore[override]
        if self.check_event(yaml.events.AliasEvent):
            raise PolicyConfigError("YAML anchors and aliases are not allowed in COGNITIVE.md")
        depth = getattr(self, "_yaml_depth", 0) + 1
        if depth > MAX_YAML_DEPTH:
            raise PolicyConfigError("COGNITIVE.md YAML nesting is too deep")
        self._yaml_depth = depth
        try:
            return super().compose_node(parent, index)
        finally:
            self._yaml_depth = depth - 1


def _front_matter_bounds(text: str) -> tuple[list[str], int]:
    text = text.lstrip("\ufeff")
    lines = text.splitlines()
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines or lines[0].strip() != "---":
        raise PolicyConfigError("COGNITIVE.md must start with a '---' YAML block")
    end = None
    for index in range(1, len(lines)):
        if lines[index].strip() in ("---", "..."):
            end = index
            break
    if end is None:
        raise PolicyConfigError("COGNITIVE.md YAML block is not closed with '---'")
    return lines, end


def extract_front_matter(text: str) -> str:
    """Return the YAML block between the opening and closing '---' lines."""
    lines, end = _front_matter_bounds(text)
    return "\n".join(lines[1:end])


def extract_policy_notes(text: str) -> str:
    """Return the bounded free-text body of a policy document."""
    try:
        lines, end = _front_matter_bounds(text)
    except PolicyConfigError:
        return ""
    body = "\n".join(lines[end + 1 :]).strip()
    return body[:MAX_CONTEXT_NOTES_CHARS]


def _mapping(value: Any, name: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyConfigError(f"{name} must be a mapping")
    for key in value:
        if not isinstance(key, str):
            raise PolicyConfigError(f"{name} keys must be strings")
    return value


def _string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PolicyConfigError(f"{name} must be a non-empty string")
    return value


def _integer(value: Any, name: str, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyConfigError(f"{name} must be an integer")
    return value


def _number(value: Any, name: str, default: float) -> float:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyConfigError(f"{name} must be a number")
    return float(value)


def _string_list(value: Any, name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return default
    if not isinstance(value, list):
        raise PolicyConfigError(f"{name} must be a list of strings")
    return tuple(_string(item, f"{name} item") for item in value)


def _boolean(value: Any, name: str, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise PolicyConfigError(f"{name} must be true or false")
    return value


def _reject_unknown_keys(mapping: dict[str, Any], allowed: frozenset[str], name: str) -> None:
    for key in mapping:
        if key not in allowed:
            raise PolicyConfigError(f"{name} contains an unsupported key")


def _positive_integer(value: Any, name: str, default: int) -> int:
    number = _integer(value, name, default)
    if number < 1:
        raise PolicyConfigError(f"{name} must be at least 1")
    return number


def heuristic_policy(window_days: int = DEFAULT_WINDOW_DAYS) -> CognitivePolicy:
    """Built-in policy used by ``--heuristic-critical-paths`` when no COGNITIVE.md is loaded."""
    return CognitivePolicy(
        spec_version=SPEC_VERSION,
        policy_owner="firmsafe-heuristic",
        window_days=window_days,
        policy_mode="heuristic",
        privacy=PrivacyConfig(),
        thresholds=ThresholdsConfig(),
        critical_path_rules=tuple(make_critical_path_rule(p, BASIS_KEYWORD, ignore_case=True) for p in DEFAULT_HEURISTIC_CRITICAL_PATH_PATTERNS),
        exclusions=ExclusionsConfig(
            bot_authors=(),
            generated_and_lockfiles=DEFAULT_GENERATED_AND_LOCKFILES,
        ),
    )


def _parse_v2_org_profile(value: Any) -> OrgProfile:
    raw = _mapping(value, "org_profile")
    _reject_unknown_keys(raw, V2_ORG_PROFILE_KEYS, "org_profile")
    return OrgProfile(
        region=_string(raw.get("region"), "org_profile.region") if raw.get("region") is not None else "GLOBAL",
        sector=_string(raw.get("sector"), "org_profile.sector") if raw.get("sector") is not None else "other",
        data_classes=_string_list(raw.get("data_classes"), "org_profile.data_classes", ()),
        frameworks=_string_list(raw.get("frameworks"), "org_profile.frameworks", ()),
    )


def _parse_v2_oversight(value: Any) -> OversightConfig:
    raw = _mapping(value, "oversight")
    _reject_unknown_keys(raw, V2_OVERSIGHT_KEYS, "oversight")
    return OversightConfig(
        enabled=_boolean(raw.get("enabled"), "oversight.enabled", True),
        window_days=_integer(raw.get("window_days"), "oversight.window_days", DEFAULT_WINDOW_DAYS),
        compare_previous_window=_boolean(
            raw.get("compare_previous_window"), "oversight.compare_previous_window", False
        ),
        large_pr_min_net_loc=_integer(
            raw.get("large_pr_min_net_loc"), "oversight.large_pr_min_net_loc", 200
        ),
        fast_approval_max_min=_number(
            raw.get("fast_approval_max_min"), "oversight.fast_approval_max_min", 3.0
        ),
        min_contributors_k=_integer(
            raw.get("min_contributors_k"), "oversight.min_contributors_k", 3
        ),
        min_large_prs_n=_integer(raw.get("min_large_prs_n"), "oversight.min_large_prs_n", 3),
        contributor_window_days=_integer(
            raw.get("contributor_window_days"), "oversight.contributor_window_days", 180
        ),
    )


def _parse_v2_yours(value: Any) -> YoursIPHygieneConfig:
    defaults = load_spdx_policy_defaults()
    raw = _mapping(value, "yours_ip_hygiene")
    _reject_unknown_keys(raw, V2_YOURS_KEYS, "yours_ip_hygiene")
    return YoursIPHygieneConfig(
        enabled=_boolean(raw.get("enabled"), "yours_ip_hygiene.enabled", True),
        copyleft_deny=_string_list(
            raw.get("copyleft_deny"), "yours_ip_hygiene.copyleft_deny", defaults["copyleft_deny"]
        ),
        copyleft_warn=_string_list(
            raw.get("copyleft_warn"), "yours_ip_hygiene.copyleft_warn", defaults["copyleft_warn"]
        ),
        check_source_maps=_boolean(
            raw.get("check_source_maps"), "yours_ip_hygiene.check_source_maps", True
        ),
    )


def _parse_v2_safe(value: Any) -> SafeComplianceConfig:
    raw = _mapping(value, "safe_compliance")
    _reject_unknown_keys(raw, V2_SAFE_KEYS, "safe_compliance")
    return SafeComplianceConfig(
        enabled=_boolean(raw.get("enabled"), "safe_compliance.enabled", False),
        trigger_scope=(
            _string(raw.get("trigger_scope"), "safe_compliance.trigger_scope")
            if raw.get("trigger_scope") is not None
            else "critical_paths_and_signals"
        ),
        max_llm_files_per_pr=_positive_integer(
            raw.get("max_llm_files_per_pr"), "safe_compliance.max_llm_files_per_pr", 25
        ),
        max_diff_chars_per_file=_positive_integer(
            raw.get("max_diff_chars_per_file"), "safe_compliance.max_diff_chars_per_file", 12000
        ),
        post_inline_comments=_boolean(
            raw.get("post_inline_comments"), "safe_compliance.post_inline_comments", False
        ),
        block_on_severity=(
            _string(raw.get("block_on_severity"), "safe_compliance.block_on_severity")
            if raw.get("block_on_severity") is not None
            else "none"
        ),
        comment_language=(
            _string(raw.get("comment_language"), "safe_compliance.comment_language")
            if raw.get("comment_language") is not None
            else "en"
        ),
    )


def _policy_from_v2_mapping(root: dict[str, Any], notes: str = "") -> CognitivePolicy:
    _reject_unknown_keys(root, V2_ROOT_KEYS, "COGNITIVE.md")
    schema_version = _string(root.get("schema_version"), "schema_version")
    if schema_version != POLICY_SCHEMA_VERSION:
        raise PolicyConfigError(f'schema_version must be the string "{POLICY_SCHEMA_VERSION}"')
    mode = (
        _string(root.get("mode"), "mode") if root.get("mode") is not None else "internal"
    )
    owner = (
        _string(root.get("policy_owner"), "policy_owner")
        if root.get("policy_owner") is not None
        else "unspecified"
    )
    paths = _string_list(root.get("critical_paths"), "critical_paths", ())
    if not paths:
        raise PolicyConfigError("critical_paths is required and must not be empty")
    exclusions_raw = root.get("exclusions")
    if exclusions_raw is None:
        exclusions = ExclusionsConfig(
            bot_authors=(), generated_and_lockfiles=DEFAULT_GENERATED_AND_LOCKFILES
        )
    elif isinstance(exclusions_raw, list):
        exclusions = ExclusionsConfig(
            bot_authors=(),
            generated_and_lockfiles=_string_list(
                exclusions_raw, "exclusions", DEFAULT_GENERATED_AND_LOCKFILES
            ),
        )
    else:
        mapping = _mapping(exclusions_raw, "exclusions")
        _reject_unknown_keys(mapping, V2_EXCLUSIONS_KEYS, "exclusions")
        exclusions = ExclusionsConfig(
            bot_authors=_string_list(
                mapping.get("bot_authors"), "exclusions.bot_authors", ()
            ),
            generated_and_lockfiles=_string_list(
                mapping.get("generated_and_lockfiles"),
                "exclusions.generated_and_lockfiles",
                DEFAULT_GENERATED_AND_LOCKFILES,
            ),
        )
    oversight = _parse_v2_oversight(root.get("oversight"))
    lanes_raw = root.get("lanes")
    if lanes_raw is None:
        lanes = DEFAULT_LANES
    else:
        lanes = _string_list(lanes_raw, "lanes", DEFAULT_LANES)
        for lane in lanes:
            if lane not in SAFE_LANES:
                raise PolicyConfigError("lanes contains an unsupported lane")
    return CognitivePolicy(
        spec_version=POLICY_SCHEMA_VERSION,
        policy_owner=owner,
        window_days=oversight.window_days,
        policy_mode="explicit",
        privacy=PrivacyConfig(
            min_distinct_contributors_k=oversight.min_contributors_k,
            min_large_prs_n=oversight.min_large_prs_n,
            contributor_window_days=oversight.contributor_window_days,
        ),
        thresholds=ThresholdsConfig(
            large_pr_net_loc=oversight.large_pr_min_net_loc,
            fast_approval_minutes=oversight.fast_approval_max_min,
        ),
        critical_path_rules=tuple(make_critical_path_rule(path) for path in paths),
        exclusions=exclusions,
        schema_version=schema_version,
        mode=mode,
        org_profile=_parse_v2_org_profile(root.get("org_profile")),
        oversight=oversight,
        yours_ip_hygiene=_parse_v2_yours(root.get("yours_ip_hygiene")),
        safe_compliance=_parse_v2_safe(root.get("safe_compliance")),
        lanes=lanes,
        context_notes=notes[:MAX_CONTEXT_NOTES_CHARS],
    )


def policy_from_mapping(data: Any, notes: str = "") -> CognitivePolicy:
    """Validate an already-parsed COGNITIVE.md mapping into a CognitivePolicy."""
    root = _mapping(data, "COGNITIVE.md")
    if root.get("schema_version") == POLICY_SCHEMA_VERSION:
        try:
            return _policy_from_v2_mapping(root, notes)
        except PolicyConfigError:
            raise
        except (TypeError, ValueError) as exc:
            raise PolicyConfigError(str(exc)) from None
    if root.get("schema_version") not in (None, "0.1.0", "0.1"):
        raise PolicyConfigError(f'schema_version must be "0.1.0" or "{POLICY_SCHEMA_VERSION}"')
    try:
        privacy_raw = _mapping(root.get("privacy"), "privacy")
        thresholds_raw = _mapping(root.get("thresholds"), "thresholds")
        exclusions_raw = _mapping(root.get("exclusions"), "exclusions")

        paths = _string_list(root.get("critical_paths"), "critical_paths", ())
        if not paths:
            raise PolicyConfigError("critical_paths is required and must not be empty")

        generated = exclusions_raw.get("generated_and_lockfiles")
        policy = CognitivePolicy(
            spec_version=_string(root.get("spec_version"), "spec_version"),
            policy_owner=_string(root.get("policy_owner"), "policy_owner"),
            window_days=_integer(root.get("window_days"), "window_days", DEFAULT_WINDOW_DAYS),
            policy_mode="explicit",
            privacy=PrivacyConfig(
                min_distinct_contributors_k=_integer(
                    privacy_raw.get("min_distinct_contributors_k"),
                    "privacy.min_distinct_contributors_k",
                    3,
                ),
                min_large_prs_n=_integer(
                    privacy_raw.get("min_large_prs_n"), "privacy.min_large_prs_n", 3
                ),
                contributor_window_days=_integer(
                    privacy_raw.get("contributor_window_days"),
                    "privacy.contributor_window_days",
                    180,
                ),
            ),
            thresholds=ThresholdsConfig(
                large_pr_net_loc=_integer(
                    thresholds_raw.get("large_pr_net_loc"), "thresholds.large_pr_net_loc", 200
                ),
                fast_approval_minutes=_number(
                    thresholds_raw.get("fast_approval_minutes"),
                    "thresholds.fast_approval_minutes",
                    3.0,
                ),
            ),
            critical_path_rules=tuple(make_critical_path_rule(path) for path in paths),
            exclusions=ExclusionsConfig(
                bot_authors=_string_list(exclusions_raw.get("bot_authors"), "exclusions.bot_authors", ()),
                generated_and_lockfiles=_string_list(
                    generated, "exclusions.generated_and_lockfiles", DEFAULT_GENERATED_AND_LOCKFILES
                ),
            ),
        )
    except PolicyConfigError:
        raise
    except (TypeError, ValueError) as exc:
        raise PolicyConfigError(str(exc)) from None

    if policy.spec_version != SPEC_VERSION:
        raise PolicyConfigError(
            f"spec_version must be the string \"{SPEC_VERSION}\""
        )
    return policy


def parse_policy_text(text: str) -> CognitivePolicy:
    """Parse the YAML block at the top of a COGNITIVE.md document."""
    block = extract_front_matter(text)
    try:
        data = yaml.load(block, Loader=_NoAliasSafeLoader)
    except PolicyConfigError:
        raise
    except RecursionError:
        raise PolicyConfigError("COGNITIVE.md YAML nesting is too deep") from None
    except yaml.YAMLError as exc:
        # PyYAML error text quotes policy content; the policy is not secret,
        # but the line/column is enough to fix the file.
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark is not None else ""
        raise PolicyConfigError(f"COGNITIVE.md YAML is invalid{where}") from None
    return policy_from_mapping(data, notes=extract_policy_notes(text))


def load_policy(path: str | Path) -> CognitivePolicy:
    """Load and validate a COGNITIVE.md file. Raise PolicyConfigError on any problem."""
    target = Path(path)
    try:
        with target.open("rb") as handle:
            raw = handle.read(MAX_POLICY_BYTES + 1)
    except OSError as exc:
        raise PolicyConfigError(f"cannot read policy file: {exc.strerror or exc}") from None
    if len(raw) > MAX_POLICY_BYTES:
        raise PolicyConfigError("COGNITIVE.md is larger than 256 KiB")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyConfigError("COGNITIVE.md must be UTF-8 text") from None
    try:
        return parse_policy_text(text)
    except PolicyConfigError as exc:
        raise PolicyConfigError(f"COGNITIVE.md: {exc}") from None


__all__ = [
    "DEFAULT_GENERATED_AND_LOCKFILES",
    "DEFAULT_HEURISTIC_CRITICAL_PATH_PATTERNS",
    "ROOT_MODULE",
    "SPEC_VERSION",
    "assign_module",
    "branch_rule_paths",
    "codeowners_patterns",
    "compile_glob",
    "declared_pattern",
    "declared_rules_from_branch_rules",
    "declared_rules_from_codeowners",
    "discovered_policy",
    "extract_front_matter",
    "extract_policy_notes",
    "group_files_by_module",
    "group_files_with_basis",
    "heuristic_policy",
    "is_excluded",
    "load_policy",
    "make_critical_path_rule",
    "structural_directories",
    "structural_rules_from_tree",
    "structural_files",
    "drop_broad_declared_rules",
    "normalize_posix_path",
    "parse_policy_text",
    "policy_from_mapping",
    "POLICY_SCHEMA_VERSION",
]
