"""Glob decision table, prefix normalization, module_path derivation and threshold floors."""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path

import pytest

from conftest import make_file

from firmsafe import policy
from firmsafe.models import BASIS_CODEOWNERS, BASIS_KEYWORD, PolicyConfigError, PrivacyConfig, ThresholdsConfig, CriticalPathRule
from firmsafe.policy import (
    DEFAULT_GENERATED_AND_LOCKFILES,
    DEFAULT_HEURISTIC_CRITICAL_PATH_PATTERNS,
    ROOT_MODULE,
    assign_module,
    branch_rule_paths,
    codeowners_patterns,
    compile_glob,
    declared_pattern,
    declared_rules_from_branch_rules,
    declared_rules_from_codeowners,
    discovered_policy,
    heuristic_policy,
    is_excluded,
    load_policy,
    make_critical_path_rule,
    normalize_posix_path,
    parse_policy_text,
    drop_broad_declared_rules,
    structural_directories,
    structural_files,
    structural_rules_from_tree,
)
from firmsafe.privacy import EphemeralPseudonymizer, is_bot_account

REPO_ROOT = Path(__file__).resolve().parents[1]

# --- Section 4.4B glob decision table ---------------------------------------

DECISION_TABLE = [
    # (pattern, must match, must not match)
    ("**", ["a.py", "a/b/c.py"], [""]),
    ("**/auth.py", ["auth.py", "src/v1/auth.py"], ["my_auth.py", "src/auth.py/x"]),
    ("db/**/migration.sql", ["db/migration.sql", "db/2026/01/migration.sql"], ["db_v2/migration.sql"]),
    ("services/billing/**", ["services/billing/a.py", "services/billing/x/y.py"], ["services/billing", "services/billing2/a.py"]),
    ("services/*.py", ["services/app.py"], ["services/sub/app.py", "services/app.js"]),
]


def matches(pattern: str, path: str) -> bool:
    return compile_glob(pattern).fullmatch(path) is not None


@pytest.mark.parametrize("pattern,must_match,must_not_match", DECISION_TABLE)
def test_glob_decision_table(pattern, must_match, must_not_match):
    for path in must_match:
        assert matches(pattern, path), f"{pattern} should match {path}"
    for path in must_not_match:
        assert not matches(pattern, path), f"{pattern} should not match {path}"


def test_universal_double_star_matches_directories_too():
    assert matches("**", "a/b")
    assert not matches("**", "")


def test_double_star_matches_zero_or_many_directories():
    regex = compile_glob("db/**/migration.sql")
    assert regex.pattern == r"^db(?:/|/.+/)migration\.sql$"
    assert matches("db/**/migration.sql", "db/1/2/3/4/migration.sql")
    assert not matches("db/**/migration.sql", "db/sub/migration.sql.bak")
    assert not matches("db/**/migration.sql", "migration.sql")


def test_leading_double_star_regex_shape():
    assert compile_glob("**/auth.py").pattern == r"^(?:.+/)?auth\.py$"
    assert matches("**/auth.py", "x/y/z/auth.py")


def test_trailing_double_star_regex_shape():
    assert compile_glob("services/billing/**").pattern == r"^services/billing/.+$"


def test_single_segment_wildcards():
    assert matches("services/a?.py", "services/ab.py")
    assert not matches("services/a?.py", "services/a/b.py")
    assert matches("services/a*.py", "services/a.py")
    assert matches("services/a.b+c.py", "services/a.b+c.py")
    assert not matches("services/a.b+c.py", "services/aXb+c.py")
    assert not matches("services/a.b+c.py", "services/aXb+c.py")


def test_regex_is_anchored():
    assert not matches("services/*.py", "xx/services/app.py")
    assert not matches("db/**/migration.sql", "prefix/db/migration.sql")


def test_consecutive_double_star_segments_collapse():
    for pattern in ("**/**", "**/**/auth.py", "db/**/**/migration.sql", "services/**/**"):
        assert compile_glob(pattern).pattern == compile_glob(
            pattern.replace("**/**", "**")
        ).pattern
    assert matches("**/**", "a.py")


@pytest.mark.parametrize("bad", ["foo**bar", "a/foo**bar/b.py", "**x/y", "x**/y"])
def test_mixed_double_star_segment_is_rejected(bad):
    with pytest.raises(PolicyConfigError):
        compile_glob(bad)


def test_patterns_are_normalized_before_compiling():
    assert compile_glob("./services//billing/**").pattern == compile_glob(
        "services/billing/**"
    ).pattern
    assert compile_glob("/services/billing/**").pattern == compile_glob(
        "services/billing/**"
    ).pattern
    assert compile_glob("services\\billing\\**").pattern == compile_glob(
        "services/billing/**"
    ).pattern


# --- A. Path normalization ----------------------------------------------------


def test_normalize_posix_path():
    assert normalize_posix_path("./a//b/") == "a/b"
    assert normalize_posix_path("\\a\\b\\c") == "a/b/c"
    assert normalize_posix_path("/a/b") == "a/b"


@pytest.mark.parametrize("bad", ["", "/", "//", "./", "a\r\nb", "a\nb", "a\rb"])
def test_normalize_posix_path_rejects_empty_and_line_breaks(bad):
    with pytest.raises(PolicyConfigError):
        normalize_posix_path(bad)


# --- C. Canonical module_path -----------------------------------------------


def test_static_prefix_wins():
    assert make_critical_path_rule("services/billing/**").static_prefix == "services/billing"
    assert make_critical_path_rule("db/**/migration.sql").static_prefix == "db"
    assert make_critical_path_rule("db/migrations/**").static_prefix == "db/migrations"
    assert make_critical_path_rule("**/migrations/**").static_prefix is None
    assert make_critical_path_rule("*.sql").static_prefix is None
    # A trailing file name is never part of the module.
    assert make_critical_path_rule("src/firmsafe/verify_export.py").static_prefix == "src/firmsafe"
    assert make_critical_path_rule("action.yml").static_prefix is None
    assert make_critical_path_rule("services/*/*.py").static_prefix == "services"


def test_module_path_from_static_prefix():
    rules = (make_critical_path_rule("services/billing/**"),)
    assert assign_module("services/billing/a.py", rules) == "services/billing"
    assert assign_module("services/billing/x/y.py", rules) == "services/billing"


def test_module_path_from_matched_file_when_pattern_starts_with_wildcard():
    rules = (make_critical_path_rule("**/migrations/**"),)
    assert assign_module("apps/core/migrations/001.sql", rules) == "apps/core/migrations"
    assert assign_module("migrations/001.sql", rules) == "migrations"


def test_declared_wildcard_pattern_takes_the_last_matching_run_of_folders():
    rule = (make_critical_path_rule("**/migrations/**", BASIS_CODEOWNERS),)
    assert assign_module("migrations/foo/migrations/001.sql", rule) == "migrations/foo/migrations"
    assert assign_module("migrations/001.sql", rule) == "migrations"
    nested = (make_critical_path_rule("**/core/api/**", BASIS_CODEOWNERS),)
    assert assign_module("apps/core/api/v2/core/api/x.py", nested) == "apps/core/api/v2/core/api"


def test_keyword_rule_keeps_the_first_folder_with_the_keyword():
    rules = tuple(make_critical_path_rule(p, "KEYWORD") for p in DEFAULT_HEURISTIC_CRITICAL_PATH_PATTERNS)
    assert assign_module("services/billing/x/billing/y.py", rules) == "services/billing"
    assert assign_module("billing/billing/a.py", rules) == "billing"


def test_root_file_maps_to_root_module():
    rules = (make_critical_path_rule("*.sql"),)
    assert assign_module("schema.sql", rules) == ROOT_MODULE
    assert ROOT_MODULE == "_root"


def test_pattern_without_a_plain_directory_uses_the_file_directory():
    assert assign_module("apps/schema.sql", (make_critical_path_rule("**/*.sql"),)) == "apps"
    assert assign_module("db/v2/schema.sql", (make_critical_path_rule("**/*.sql"),)) == "db/v2"
    assert assign_module("schema.sql", (make_critical_path_rule("**/*.sql"),)) == ROOT_MODULE
    assert assign_module("src/a.py", (make_critical_path_rule("**"),)) == "src"
    assert assign_module("src/firmsafe/a.py", (make_critical_path_rule("**"),)) == "src/firmsafe"
    assert assign_module("a.py", (make_critical_path_rule("**"),)) == ROOT_MODULE


def test_module_path_is_always_a_directory():
    rule = (make_critical_path_rule("src/firmsafe/verify_export.py"),)
    assert assign_module("src/firmsafe/verify_export.py", rule) == "src/firmsafe"
    rule = (make_critical_path_rule("action.yml"),)
    assert assign_module("action.yml", rule) == ROOT_MODULE
    assert assign_module("db/action.yml", (make_critical_path_rule("**/action.yml"),)) == "db"
    assert assign_module("db/v1/action.yml", (make_critical_path_rule("**/action.yml"),)) == "db/v1"


def test_heuristic_module_path_uses_first_keyword_directory():
    rules = tuple(make_critical_path_rule(p) for p in DEFAULT_HEURISTIC_CRITICAL_PATH_PATTERNS)
    assert assign_module("services/billing/stripe/charge.py", rules) == "services/billing"
    assert assign_module("auth/jwt.py", rules) == "auth"
    assert assign_module("services/billing2/a.py", rules) == "services/billing2"
    assert assign_module("services/deploy/x.py", rules) is None


def test_folder_keywords_match_in_any_letter_case_and_keep_the_spelling_of_the_repository():
    rules = heuristic_policy().critical_path_rules
    assert assign_module("src/Shop/Component/Payment/Controller/CaptureController.php", rules) == (
        "src/Shop/Component/Payment"
    )
    assert assign_module("src/Shop/Component/Payment/x.php", rules) == "src/Shop/Component/Payment"
    assert assign_module("src/Security/Auth/Token.php", rules) == "src/Security/Auth"
    assert assign_module("app/MIGRATIONS/001_init.py", rules) == "app/MIGRATIONS"
    assert assign_module("services/Billing/stripe/charge.py", rules) == "services/Billing"
    assert assign_module("services/BILLING/a.py", rules) == "services/BILLING"
    # The first folder with the keyword counts, whatever its letter case.
    assert assign_module("src/Payments/Api/payment.js", rules) == "src/Payments"
    # A letter that only looks like an ASCII one is not the keyword, and a word
    # that merely contains other letters of it is not either.
    assert assign_module("\u0430uth/jwt.py", rules) is None
    assert assign_module("src/Shop/Component/Channel/Model/x.php", rules) is None
    assert assign_module("src/Shop/Component/Core/x.php", rules) is None


def test_only_the_built_in_keywords_match_in_any_letter_case():
    # A pattern from a policy file or a declaration matches as it is written.
    explicit = (make_critical_path_rule("services/Billing/**"),)
    assert assign_module("services/Billing/a.py", explicit) == "services/Billing"
    assert assign_module("services/billing/a.py", explicit) is None
    declared = (make_critical_path_rule("src/Payments/**", BASIS_CODEOWNERS),)
    assert assign_module("src/payments/a.py", declared) is None
    wildcard = (make_critical_path_rule("**/Migrations/**", BASIS_CODEOWNERS),)
    assert assign_module("db/migrations/001.sql", wildcard) is None
    assert assign_module("db/Migrations/001.sql", wildcard) == "db/Migrations"
    # A keyword rule built without the flag stays case-sensitive, like every other rule.
    plain = tuple(make_critical_path_rule(p, BASIS_KEYWORD) for p in DEFAULT_HEURISTIC_CRITICAL_PATH_PATTERNS)
    assert assign_module("src/Shop/Component/Payment/x.php", plain) is None
    assert assign_module("src/Shop/Component/payment/x.py", plain) == "src/Shop/Component/payment"


def test_keyword_rules_say_that_they_ignore_letter_case():
    keywords = heuristic_policy().critical_path_rules
    assert all(rule.basis == BASIS_KEYWORD and rule.ignore_case is True for rule in keywords)
    assert all(rule.regex.flags & re.IGNORECASE and rule.regex.flags & re.ASCII for rule in keywords)
    literal = make_critical_path_rule("services/billing/**")
    assert literal.ignore_case is False and not literal.regex.flags & re.IGNORECASE
    pattern = re.compile("^a/.+$")
    with pytest.raises(ValueError, match="ignore_case"):
        CriticalPathRule(raw_pattern="a/**", static_prefix="a", regex=pattern, ignore_case=True)
    with pytest.raises(ValueError, match="ignore_case"):
        CriticalPathRule(raw_pattern="a/**", static_prefix="a", regex=pattern, ignore_case="yes")
    with pytest.raises(PolicyConfigError, match="ignore_case"):
        compile_glob("**/*auth*/**", "yes")
    # One pattern, two spellings of the flag: both are compiled and kept apart.
    assert compile_glob("**/*auth*/**") is compile_glob("**/*auth*/**")
    assert compile_glob("**/*auth*/**", ignore_case=True) is not compile_glob("**/*auth*/**")


def test_first_matching_rule_decides():
    rules = (make_critical_path_rule("services/billing/gateway/**"), make_critical_path_rule("services/billing/**"))
    assert assign_module("services/billing/gateway/x.py", rules) == "services/billing/gateway"
    assert assign_module("services/billing/other.py", rules) == "services/billing"


def test_exclusions_run_before_critical_path_matching():
    assert is_excluded("services/billing/package-lock.json", DEFAULT_GENERATED_AND_LOCKFILES)
    assert is_excluded("package-lock.json", DEFAULT_GENERATED_AND_LOCKFILES)
    assert is_excluded("web/static/app.min.js", DEFAULT_GENERATED_AND_LOCKFILES)
    assert is_excluded("pkg/api.pb.go", DEFAULT_GENERATED_AND_LOCKFILES)
    assert is_excluded("tests/snapshots/x.txt", DEFAULT_GENERATED_AND_LOCKFILES)
    assert not is_excluded("services/billing/app.py", DEFAULT_GENERATED_AND_LOCKFILES)


def test_group_files_by_module_applies_exclusions_first():
    pol = policy.policy_from_mapping(
        {
            "spec_version": "0.1",
            "policy_owner": "team",
            "critical_paths": ["services/**"],
        }
    )
    files = (
        make_file("services/billing/app.py"),
        make_file("services/billing/package-lock.json", additions=1, deletions=1),
        make_file("docs/readme.md"),
    )
    buckets = policy.group_files_by_module(files, pol)
    assert set(buckets) == {"services"}
    assert [f.filename for f in buckets["services"]] == ["services/billing/app.py"]


# --- Threshold floors --------------------------------------------------------


@pytest.mark.parametrize("value", [2, 1, 0, -1])
def test_min_distinct_contributors_k_floor(value):
    with pytest.raises(PolicyConfigError):
        PrivacyConfig(min_distinct_contributors_k=value)


@pytest.mark.parametrize("value", [2, 1, 0, -1])
def test_min_large_prs_n_floor(value):
    with pytest.raises(PolicyConfigError):
        PrivacyConfig(min_large_prs_n=value)


def test_privacy_defaults_and_highest_allowed_values():
    base = PrivacyConfig()
    assert (base.min_distinct_contributors_k, base.min_large_prs_n) == (3, 3)
    assert PrivacyConfig(min_distinct_contributors_k=4, min_large_prs_n=4).min_large_prs_n == 4


def test_contributor_window_floor():
    with pytest.raises(PolicyConfigError):
        PrivacyConfig(contributor_window_days=89)
    assert PrivacyConfig(contributor_window_days=90).contributor_window_days == 90


def test_thresholds_validation():
    with pytest.raises(PolicyConfigError):
        ThresholdsConfig(large_pr_net_loc=0)
    with pytest.raises(PolicyConfigError):
        ThresholdsConfig(fast_approval_minutes=0)
    assert ThresholdsConfig(fast_approval_minutes=2).fast_approval_minutes == 2.0


def test_boolean_is_not_a_threshold():
    with pytest.raises((PolicyConfigError, ValueError)):
        PrivacyConfig(min_distinct_contributors_k=True)
    with pytest.raises((PolicyConfigError, ValueError)):
        ThresholdsConfig(large_pr_net_loc=True)


# --- COGNITIVE.md parsing ----------------------------------------------------


GOOD_POLICY = """
---
spec_version: "0.1"
policy_owner: "platform-team"
window_days: 120
privacy:
  min_distinct_contributors_k: 4
  min_large_prs_n: 5
  contributor_window_days: 270
thresholds:
  large_pr_net_loc: 150
  fast_approval_minutes: 2.5
critical_paths:
  - "services/billing/**"
  - "db/migrations/**"
exclusions:
  bot_authors:
    - "dependabot[bot]"
  generated_and_lockfiles:
    - "**/package-lock.json"
---
# Review policy
Free text below.
"""


def test_parse_policy_text_reads_every_key():
    pol = parse_policy_text(GOOD_POLICY)
    assert pol.policy_mode == "explicit"
    assert pol.spec_version == "0.1"
    assert pol.policy_owner == "platform-team"
    assert pol.window_days == 120
    assert pol.privacy.min_distinct_contributors_k == 4
    assert pol.privacy.min_large_prs_n == 5
    assert pol.privacy.contributor_window_days == 270
    assert pol.thresholds.large_pr_net_loc == 150
    assert pol.thresholds.fast_approval_minutes == 2.5
    assert pol.exclusions.bot_authors == ("dependabot[bot]",)
    assert pol.exclusions.generated_and_lockfiles == ("**/package-lock.json",)
    assert pol.critical_path_rules[0].static_prefix == "services/billing"
    assert pol.critical_path_rules[1].static_prefix == "db/migrations"
    assert pol.contributor_window_days == 270


def test_parse_policy_text_applies_defaults_when_keys_are_omitted():
    pol = parse_policy_text(
        '---\nspec_version: "0.1"\npolicy_owner: "team"\n'
        'critical_paths:\n  - "src/**"\n---\n'
    )
    assert pol.window_days == 90
    assert pol.privacy == PrivacyConfig()
    assert pol.thresholds == ThresholdsConfig()
    assert pol.exclusions.bot_authors == ()
    assert pol.exclusions.generated_and_lockfiles == DEFAULT_GENERATED_AND_LOCKFILES
    assert pol.contributor_window_days == 180


def test_parse_policy_text_rejects_thresholds_below_floor():
    bad = GOOD_POLICY.replace("min_large_prs_n: 5", "min_large_prs_n: 2")
    with pytest.raises(PolicyConfigError):
        parse_policy_text(bad)
    bad = GOOD_POLICY.replace("min_distinct_contributors_k: 4", "min_distinct_contributors_k: 2")
    with pytest.raises(PolicyConfigError):
        parse_policy_text(bad)


@pytest.mark.parametrize(
    "document",
    [
        '# no front matter\n',
        'spec_version: "0.1"\n',
        '---\nspec_version: "0.1"\n',  # never closed
        '---\nspec_version: "0.1"\npolicy_owner: "t"\ncritical_paths: []\n---\n',
        '---\nspec_version: "0.1"\npolicy_owner: "t"\n---\n',  # critical_paths missing
        '---\nspec_version: "0.1"\ncritical_paths: ["a/**"]\n---\n',
        '---\nspec_version: "0.2"\npolicy_owner: "t"\ncritical_paths: ["a/**"]\n---\n',
        '---\nspec_version: "0.1"\npolicy_owner: "t"\ncritical_paths: ["foo**bar"]\n---\n',
        '---\nspec_version: "0.1"\npolicy_owner: "t"\ncritical_paths: [""]\n---\n',
        '---\nspec_version: "0.1"\npolicy_owner: "t"\ncritical_paths: "a/**"\n---\n',
        '---\nspec_version: "0.1"\npolicy_owner: "t"\nwindow_days: 0\ncritical_paths: ["a/**"]\n---\n',
        '---\nspec_version: "0.1"\npolicy_owner: "t"\nwindow_days: true\ncritical_paths: ["a/**"]\n---\n',
        "---\nspec_version: [unbalanced\n---\n",
        "---\n- list\n---\n",
        "---\nanchor: &a {x: 1}\nother: *a\n---\n",
    ],
)
def test_invalid_policies_raise_policy_config_error(document):
    with pytest.raises(PolicyConfigError):
        parse_policy_text(document)


def test_load_policy_reads_the_repository_policy(tmp_path):
    target = tmp_path / "COGNITIVE.md"
    target.write_text(GOOD_POLICY, encoding="utf-8")
    assert load_policy(target).window_days == 120


def test_load_policy_missing_file_is_a_config_error():
    with pytest.raises(PolicyConfigError):
        load_policy("/nonexistent-dir/COGNITIVE.md")


def test_heuristic_policy_matches_readme_patterns():
    pol = heuristic_policy()
    assert pol.policy_mode == "heuristic"
    assert len(pol.critical_path_rules) == len(DEFAULT_HEURISTIC_CRITICAL_PATH_PATTERNS) == 9
    assert all(rule.static_prefix is None for rule in pol.critical_path_rules)
    assert pol.exclusions.generated_and_lockfiles == DEFAULT_GENERATED_AND_LOCKFILES
    assert pol.window_days == 90
    assert pol.contributor_window_days == 180
    assert not is_excluded("services/billing/app.py", pol.exclusions.generated_and_lockfiles)


def test_dogfood_policy_loads_and_buckets_real_paths():
    pol = load_policy(REPO_ROOT / "COGNITIVE.md")
    rules = pol.critical_path_rules
    assert pol.policy_owner == "firmsafe-maintainers"
    assert assign_module("src/firmsafe/privacy.py", rules) == "src/firmsafe"
    assert assign_module("scripts/verify_export.py", rules) == "scripts"
    assert assign_module("action.yml", rules) == ROOT_MODULE
    assert assign_module("requirements-action.txt", rules) == ROOT_MODULE
    assert assign_module("README.md", rules) is None


# --- Privacy -----------------------------------------------------------------


def test_pseudonymizer_tokens_are_stable_within_a_run_and_random_between_runs():
    first, second = EphemeralPseudonymizer(), EphemeralPseudonymizer()
    assert re.fullmatch(r"[0-9a-f]{64}", first.token(" Alice ")) is not None
    assert first.token(" Alice ") == first.token("alice")
    assert first.token("alice") == first.token("ALICE")
    assert first.token("alice") != first.token("bob")
    assert first.token("alice") != second.token("alice")


def test_pseudonymizer_does_not_expose_the_key():
    unit = EphemeralPseudonymizer()
    assert unit._key.hex() not in repr(unit)
    assert repr(unit) == "EphemeralPseudonymizer(<key redacted>)"
    assert unit.token("alice") not in repr(unit)


def test_pseudonymizer_rejects_non_string_input():
    with pytest.raises(TypeError):
        EphemeralPseudonymizer().token(123)  # type: ignore[arg-type]


def test_is_bot_account():
    assert is_bot_account("dependabot", "Bot", ())
    assert is_bot_account("dependabot[bot]", None, ())
    assert is_bot_account("AnyOne", None, ("anyone",))
    assert not is_bot_account("anyone", "User", ())


def test_network_is_blocked_for_every_test():
    import socket

    with pytest.raises(RuntimeError, match="Network access is blocked"):
        socket.create_connection(("127.0.0.1", 9), timeout=1)
    with pytest.raises(RuntimeError, match="Network access is blocked"):
        socket.socket().connect(("127.0.0.1", 9))


def test_package_root_imports_only_the_standard_library():
    import ast
    import sys

    source = REPO_ROOT / "src" / "firmsafe" / "__init__.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            roots.add((node.module or "").split(".")[0])
    assert roots <= set(sys.stdlib_module_names)
    import firmsafe

    assert firmsafe.__version__ == "0.2.0"
    assert firmsafe.__all__ == ["__version__"]


def test_package_root_does_not_import_yaml():
    import subprocess
    import sys

    # The package root, models and privacy must import with PyYAML blocked.
    probe = (
        "import builtins, sys\n"
        "real = builtins.__import__\n"
        "def blocked(name, *a, **k):\n"
        "    if name == 'yaml': raise ImportError('yaml must not be imported')\n"
        "    return real(name, *a, **k)\n"
        "builtins.__import__ = blocked\n"
        "import firmsafe, firmsafe.models, firmsafe.privacy\n"
        "print('ok')\n"
    )
    out = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=False)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "ok"


# --- No-setup discovery -------------------------------------------------------


def test_codeowners_paths_become_declared_rules_and_owners_are_dropped():
    text = (
        "# Code owners\n"
        "*       @acme/devs\n"
        "/docs/   @docs-team alice@example.com\n"
        "src/**   @backend\n"
        "*.go    @go-owners @another\n"
        "build/*.js @frontend\n"
        "foo**bar @someone\n"
    )
    patterns = codeowners_patterns(text)
    assert patterns == ("*", "/docs/", "src/**", "*.go", "build/*.js", "foo**bar")
    assert all("@" not in pattern and "alice" not in pattern for pattern in patterns)
    rules = declared_rules_from_codeowners(text)
    assert [(rule.raw_pattern, rule.basis, rule.static_prefix) for rule in rules] == [
        ("docs/**", "CODEOWNERS", "docs"),
        ("src/**", "CODEOWNERS", "src"),
        ("*.go", "CODEOWNERS", None),
        ("build/*.js", "CODEOWNERS", "build"),
    ]
    dumped = repr(rules) + repr(patterns)
    assert "acme" not in dumped and "alice" not in dumped and "backend" not in dumped


@pytest.mark.parametrize("raw, expected", [
    ("docs/", "docs/**"),
    ("/docs/", "docs/**"),
    ("docs/**/", "docs/**"),
    ("./lib/x", "lib/x"),
    ("*", None),
    ("**", None),
    ("#comment", None),
    ("", None),
    ("a\nb", None),
    ("//", None),
    (42, None),
])
def test_declared_pattern_conversion(raw, expected):
    assert declared_pattern(raw) == expected


def test_directory_patterns_cover_the_whole_directory():
    rules = declared_rules_from_codeowners("lib/ @team\n")
    assert rules[0].regex.fullmatch("lib/deep/file.py") and rules[0].regex.fullmatch("lib/x")
    assert not rules[0].regex.fullmatch("library/x")


@pytest.mark.parametrize(
    "line",
    ["@acme/devs", "@team @other", "alice@example.com", "alice@example.com @team", "src/**", "# /src/ @team",
     "src/** # a comment", "src/** nonsense", "src/** TODO assign an owner",
     "src/** # contact alice@example.com", "src/** # @team", "src/** # acme/backend"],
)
def test_lines_without_a_path_and_an_owner_name_no_path(line):
    assert codeowners_patterns(line) == ()
    assert declared_rules_from_codeowners(line) == ()


def test_owner_only_lines_are_dropped_before_any_rule_exists():
    text = "@acme/devs\nalice@example.com\nsrc/** @backend alice@example.com\n/infra/ @platform\n"
    rules = declared_rules_from_codeowners(text)
    assert [rule.raw_pattern for rule in rules] == ["src/**", "infra/**"]
    dumped = repr(rules) + repr(codeowners_patterns(text))
    for owner in ("acme", "alice", "backend", "platform", "@"):
        assert owner not in dumped


def test_oversized_rule_lists_are_treated_as_absent():
    assert branch_rule_paths([{"type": "file_path_restriction", "parameters": {"restricted_file_paths": ["a/"] * 2001}}]) == ()
    # 2,001 paths spread over many rules are still over the limit.
    spread = [{"type": "file_path_restriction", "parameters": {"restricted_file_paths": [f"d{i}/"]}} for i in range(2001)]
    assert branch_rule_paths(spread) == ()
    assert len(branch_rule_paths(spread[:2000])) == 2000
    assert branch_rule_paths([{"type": "other"}] * 5000 + spread[:2]) == ("d0/", "d1/")
    assert codeowners_patterns("\n".join(f"dir{i}/ @team" for i in range(3000))) == ()
    assert codeowners_patterns("ok/ @team\n" + "x" * 401 + " @team\nother/ @team") == ()
    assert declared_rules_from_codeowners("ok/ @team\n" + "x" * 401 + " @team") == ()
    # One over-long tree path makes the whole tree unavailable.
    assert structural_directories(["ok/Dockerfile", "x" * 1025]) == ()
    assert branch_rule_paths([{"type": "file_path_restriction", "parameters": {"restricted_file_paths": ["x" * 401]}}]) == ()
    assert structural_directories(["a/Dockerfile"] * 100001) == ()
    assert "long" not in structural_directories(["long/" + "x" * 1024 + ".tf"])


def test_directory_names_are_never_interpreted_as_patterns():
    rules = structural_rules_from_tree(
        ["foo**bar/x.tf", "a*b/Dockerfile", "x?/Dockerfile.prod", "ok/Dockerfile", "infra/main.tf"]
    )
    assert sorted(rule.raw_pattern for rule in rules) == ["infra/main.tf", "ok/Dockerfile"]
    assert assign_module("a*c/Dockerfile", rules) is None
    assert assign_module("anything/other.tf", rules) is None


def test_branch_rule_restricted_paths_become_declared_rules():
    response = [
        {"type": "pull_request", "parameters": {"required_approving_review_count": 2}},
        {"type": "file_path_restriction", "parameters": {"restricted_file_paths": [".github/workflows/*", "lib/"]}},
        {"type": "file_path_restriction", "parameters": {"restricted_file_paths": ["*.env", 7]}},
        {"type": "file_path_restriction", "parameters": None},
        {"type": "file_path_restriction"},
    ]
    assert branch_rule_paths(response) == (".github/workflows/*", "lib/", "*.env")
    rules = declared_rules_from_branch_rules(response)
    assert [(rule.raw_pattern, rule.basis) for rule in rules] == [
        (".github/workflows/*", "BRANCH_RULE"),
        ("lib/**", "BRANCH_RULE"),
        ("*.env", "BRANCH_RULE"),
    ]
    assert branch_rule_paths({"type": "file_path_restriction"}) == ()
    assert declared_rules_from_branch_rules(None) == ()


TREE = [
    ".github/workflows/ci.yml",
    ".github/dependabot.yml",
    "Dockerfile",
    "apps/api/Dockerfile.prod",
    "apps/api/Dockerfile.deny",
    "deploy/docker-compose.yml",
    "infra/main.tf",
    "infra/modules/x/outputs.tf.json",
    "infra/modules/x/README.md",
    "k8s/prod/deployment.yaml",
    "charts/shop/Chart.yaml",
    "charts/shop/values.yaml",
    "db/migrate/20261001000000_add_users.rb",
    "db/migrate/20261002000000_add_ledger.rb",
    "db/versions/0001_init.up.sql",
    "db/versions/0001_init.down.sql",
    "services/auth/jwt.py",
    "docs/notes.sql",
]


def test_whole_folders_come_only_from_workflows_kubernetes_helm_and_migrations():
    found = structural_directories(TREE)
    assert sorted(found) == [".github/workflows", "charts/shop", "db/migrate", "db/versions", "k8s/prod"]
    assert found[0] == ".github/workflows" and found[-1].count("/") == 1  # shallowest first


def test_deployment_and_infrastructure_files_are_critical_path_by_themselves():
    assert structural_files(TREE) == (
        "Dockerfile",
        "apps/api/Dockerfile.deny",
        "apps/api/Dockerfile.prod",
        "deploy/docker-compose.yml",
        "infra/main.tf",
        "infra/modules/x/outputs.tf.json",
    )
    rules = structural_rules_from_tree(TREE)
    assert all(rule.basis == "FILE_TREE" for rule in rules)
    by_pattern = {rule.raw_pattern: rule for rule in rules}
    # A single file belongs to the module of the folder that contains it.
    assert by_pattern["apps/api/Dockerfile.prod"].static_prefix == "apps/api"
    assert assign_module("apps/api/Dockerfile.prod", rules) == "apps/api"
    # ...and does not make the rest of that folder a critical code path.
    assert assign_module("apps/api/v2/handlers/auth.py", rules) is None
    assert assign_module("deploy/deploy.sh", rules) is None
    assert assign_module("infra/modules/x/other.py", rules) is None
    assert assign_module("Dockerfile", rules) == "_root"
    assert assign_module("README.md", rules) is None
    assert assign_module("db/migrate/20261001000000_add_users.rb", rules) == "db/migrate"
    assert assign_module("db/migrate/README.md", rules) == "db/migrate"  # a migration folder is whole


def test_many_single_files_are_capped():
    files = [f"svc{i}/Dockerfile" for i in range(600)]
    assert len(structural_files(files)) == 512
    assert len(structural_rules_from_tree(files)) == 512


def test_migration_folder_needs_two_versioned_files():
    assert "db" in structural_directories(["db/0001_a.sql", "db/0002_b.sql"])
    assert "db" not in structural_directories(["db/0001_a.sql"])
    assert "db" in structural_directories(["db/up.sql", "db/down.sql"])
    assert "db" in structural_directories(["db/V1__init.sql", "db/V2__add.sql"])
    assert "db" not in structural_directories(["db/schema.sql", "db/notes.txt"])
    assert "db" not in structural_directories(["db/version.py", "db/upgrade.py"])


@pytest.mark.parametrize(
    "path",
    [
        "Dockerfile", "Dockerfile.prod", "api.Dockerfile", "build/web.Dockerfile",
        "docker-compose.yml", "docker-compose-dev.yaml", "docker-composeoverride.yaml", "compose.yml",
        "compose.prod.yaml", "compose-ci.yaml", "composeprod.yml",
        "infra/main.tf", "infra/x.tf.json", "deploy/job.k8s.yaml", "deploy/job.k8s.json",
        "deploy/job.kubernetes.yml", "deploy/job.minikube.json",
    ],
)
def test_single_file_forms(path):
    assert structural_files([path]) == (path,)
    assert structural_directories([path]) == ()


@pytest.mark.parametrize(
    "path",
    ["k8s/deploy.yaml", "k8s/deploy.json", "k8s/deploy.kubernetes.yml", "helm/x/job.minikube.json",
     "charts/shop/Chart.yaml", "charts/shop/Chart.yml", "charts/shop/Chart.lock",
     "overlays/dev/kustomization.yaml", "overlays/dev/kustomization.yml"],
)
def test_kubernetes_and_helm_folder_forms(path):
    directory = path.rpartition("/")[0]
    assert structural_directories([path]) == (directory,)
    assert structural_files([path]) == ()


def test_root_level_kubernetes_files_mark_no_folder():
    assert structural_directories(["kustomization.yaml", "Chart.yaml"]) == ()
    assert structural_files(["kustomization.yaml", "Chart.yaml", "deploy.job.k8s.yaml"]) == ("deploy.job.k8s.yaml",)


@pytest.mark.parametrize(
    "path",
    ["docs/composer.json", "docs/notes.sql", "compose/readme.md", "app/counter.yaml", "x.k8s.txt",
     "infra/README.md", "main.tf.bak", "chart/values.yaml", "db/notes.sql", "config/app.yaml", "docs/faq.yml"],
)
def test_non_structural_files_are_ignored(path):
    assert structural_directories([path]) == ()
    assert structural_files([path]) == ()


@pytest.mark.parametrize(
    "path",
    ["k8s/docker-compose.yml", "helm/x/job.k8s.json", "charts/shop/main.tf", "k8s/Dockerfile", "k8s/notes.tf.json"],
)
def test_inside_a_kubernetes_or_helm_folder_every_yaml_and_infrastructure_file_marks_the_folder(path):
    directory = path.rpartition("/")[0]
    assert structural_directories([path]) == (directory,)
    assert structural_files([path]) == ()


def test_root_is_never_a_whole_folder():
    assert structural_directories(["kustomization.yaml", "Chart.yaml", "up.sql", "down.sql"]) == ()
    assert structural_rules_from_tree(["up.sql", "down.sql"]) == ()


def test_an_npm_scope_inside_a_declared_path_is_a_path_not_an_owner():
    rules = declared_rules_from_codeowners("packages/@acme/core/ @team\n@acme/billing/ @team\n")
    assert [rule.raw_pattern for rule in rules] == ["packages/@acme/core/**", "@acme/billing/**"]
    assert rules[0].static_prefix == "packages/@acme/core"
    # Without the trailing slash, "@acme/billing" reads as a team owner, not a path.
    assert codeowners_patterns("@acme/billing @team") == ()
    assert codeowners_patterns("src/** acme/backend") == ("src/**",)  # a team written without "@"
    assert codeowners_patterns("src/** @team # alice@example.com is away") == ("src/**",)


    assert declared_rules_from_branch_rules(
        [{"type": "file_path_restriction", "parameters": {"restricted_file_paths": ["packages/@acme/core/"]}}]
    )[0].raw_pattern == "packages/@acme/core/**"


def test_declared_rules_are_capped_once_across_all_sources():
    many = "\n".join(f"dir{index:04d}/ @team" for index in range(400))
    widened = discovered_policy(
        heuristic_policy(),
        codeowners_texts=[many, many.replace("dir", "box"), many.replace("dir", "pkg")],
        tree_paths=("x",),
        tree_complete=True,
    )
    declared = [rule for rule in widened.critical_path_rules if rule.basis == "CODEOWNERS"]
    assert len(declared) == policy.MAX_DECLARED_RULES
    assert [rule.raw_pattern for rule in declared][:2] == ["dir0000/**", "dir0001/**"]
    assert all(rule.raw_pattern.startswith(("dir", "box", "pkg")) for rule in declared)


def test_declared_measuring_is_bounded(monkeypatch):
    tree = [f"z{i}" for i in range(100)]
    rules = tuple(make_critical_path_rule(f"**/never{i}/x", "CODEOWNERS") for i in range(500))
    assert drop_broad_declared_rules(rules, tree) == rules  # 50,000 comparisons: all measured
    monkeypatch.setattr(policy, "MAX_DECLARED_COMPARISONS", 2500)
    measured = drop_broad_declared_rules(rules, tree)
    # The 25 rules that fit in the budget are kept; the rest could not be measured.
    assert len(measured) == 25 and all(rule in rules for rule in measured)


def test_over_limit_trees_are_not_used_even_when_called_complete():
    base = heuristic_policy()
    for tree in (tuple(f"dir{i}/x" for i in range(100001)), ("ok", "x" * 1025)):
        widened = discovered_policy(
            base, codeowners_texts=["src/** @team\n"], tree_paths=tree, tree_complete=True
        )
        assert widened.critical_path_rules == base.critical_path_rules


def test_a_manifest_file_outside_a_kubernetes_folder_is_a_single_file():
    rules = {rule.raw_pattern: rule for rule in structural_rules_from_tree(["deploy/job.k8s.yaml", "deploy/other.yaml"])}
    assert sorted(rules) == ["deploy/job.k8s.yaml"]
    assert assign_module("deploy/other.yaml", list(rules.values())) is None


def test_a_single_file_wins_over_a_whole_folder_rule_above_it():
    rules = structural_rules_from_tree(["deploy/kustomization.yaml", "deploy/sub/main.tf", "deploy/other.py"])
    assert [rule.raw_pattern for rule in rules] == ["deploy/sub/main.tf", "deploy/**"]
    assert assign_module("deploy/sub/main.tf", rules) == "deploy/sub"
    assert assign_module("deploy/other.py", rules) == "deploy"  # the Kubernetes folder is whole
    assert assign_module("deploy/sub/other.py", rules) == "deploy"  # a whole folder covers its subfolders
    assert assign_module("deployed/x.py", rules) is None


def test_structural_rules_are_ordered_deepest_first():
    rules = structural_rules_from_tree(["a/Dockerfile", "a/b/Dockerfile", "a/b/c.tf", "a/kustomization.yaml"])
    assert [rule.raw_pattern for rule in rules] == ["a/b/Dockerfile", "a/b/c.tf", "a/Dockerfile", "a/**"]


def test_nested_deployment_files_keep_their_own_module():
    rules = structural_rules_from_tree(["infra/Dockerfile", "infra/terraform/main.tf"])
    assert assign_module("infra/terraform/main.tf", rules) == "infra/terraform"
    assert assign_module("infra/Dockerfile", rules) == "infra"
    assert assign_module("infra/terraform/modules/x/a.tf", rules) is None


FILLER = tuple(f"apps/web/file{index}.py" for index in range(40))


def test_broad_declared_paths_are_dropped():
    tree = tuple(f"packages/pkg{index % 9}/mod{index}/file{index}.py" for index in range(90)) + tuple(
        f"apps/web/f{index}.py" for index in range(10)
    )
    rules = declared_rules_from_codeowners("packages/** @team\napps/web/ @web\napps/api/v2/ @api\nDockerfile @ops\n")
    kept = [rule.raw_pattern for rule in drop_broad_declared_rules(rules, tree)]
    # packages/ covers 90 of 100 files and is dropped; apps/web/ covers 10 of 100 and stays.
    assert sorted(kept) == ["Dockerfile", "apps/api/v2/**", "apps/web/**"]


def test_declared_path_breadth_threshold_is_one_fifth():
    rules = declared_rules_from_codeowners("lib/** @team\n")
    # 1 of 5 files is exactly one fifth: dropped. 1 of 6 is not: kept.
    assert drop_broad_declared_rules(rules, [f"lib/a{i}" for i in range(1)] + [f"z{i}" for i in range(4)]) == ()
    assert drop_broad_declared_rules(rules, ["lib/a"] + [f"z{i}" for i in range(5)]) == rules
    # 2 of 10 files is one fifth: dropped.
    assert drop_broad_declared_rules(rules, ["lib/a", "lib/b"] + [f"z{i}" for i in range(8)]) == ()
    assert drop_broad_declared_rules(rules, ["lib/a"] + [f"z{i}" for i in range(9)]) == rules


def test_declared_file_paths_and_wildcard_leading_paths_are_measured_too():
    tree = ["docker-compose.yml", "web/docker-compose.yml"] + [f"z{i}" for i in range(6)]
    broad = declared_rules_from_codeowners("**/docker-compose.yml @ops\n")
    narrow = declared_rules_from_codeowners("web/docker-compose.yml @ops\n")
    assert drop_broad_declared_rules(broad, tree) == ()  # 2 of 8 files
    assert drop_broad_declared_rules(narrow, tree) == narrow  # 1 of 8 files


def test_declared_paths_are_dropped_without_a_usable_tree():
    base = heuristic_policy()
    same = discovered_policy(
        base,
        codeowners_texts=["src/payments/ @team\n"],
        branch_rules=[{"type": "file_path_restriction", "parameters": {"restricted_file_paths": ["lib/"]}}],
        tree_paths=("Dockerfile", "lib/x.py"),
    )
    assert same.critical_path_rules == base.critical_path_rules  # nothing declared, nothing structural
    widened = discovered_policy(
        base,
        codeowners_texts=["src/payments/ @team\n"],
        branch_rules=[{"type": "file_path_restriction", "parameters": {"restricted_file_paths": ["lib/"]}}],
        tree_paths=("Dockerfile", "lib/x.py", "src/payments/charge.py", *FILLER),
        tree_complete=True,
    )
    assert [(rule.raw_pattern, rule.basis) for rule in widened.critical_path_rules][:4] == [
        ("src/payments/**", "CODEOWNERS"),
        ("lib/**", "BRANCH_RULE"),
        ("Dockerfile", "FILE_TREE"),
        ("**/*auth*/**", "KEYWORD"),
    ]


def test_discovered_policy_orders_declared_then_structural_then_keyword():
    base = heuristic_policy()
    tree = [".github/workflows/ci.yml", "services/auth/jwt.py", *(f"apps/web/f{i}.py" for i in range(20))]
    widened = discovered_policy(
        base,
        codeowners_texts=["src/** @team\n"],
        branch_rules=[{"type": "file_path_restriction", "parameters": {"restricted_file_paths": ["lib/"]}}],
        tree_paths=tree,
        tree_complete=True,
    )
    bases = [rule.basis for rule in widened.critical_path_rules]
    assert bases[:2] == ["CODEOWNERS", "BRANCH_RULE"]
    assert bases[2] == "FILE_TREE" and bases[3:].count("FILE_TREE") == 0
    assert set(bases[3:]) == {"KEYWORD"} and len(bases[3:]) == 9
    assert widened.policy_mode == "heuristic" and widened.privacy == base.privacy
    assert [rule.raw_pattern for rule in widened.critical_path_rules][:3] == ["src/**", "lib/**", ".github/workflows/**"]
    assert assign_module("services/auth/jwt.py", widened.critical_path_rules) == "services/auth"
    assert assign_module("src/auth/jwt.py", widened.critical_path_rules) == "src"


def test_discovery_never_changes_an_explicit_policy():
    explicit = load_policy(REPO_ROOT / "COGNITIVE.md")
    same = discovered_policy(explicit, ["* @all\n"], [], ["Dockerfile"])
    assert same is explicit
    assert all(rule.basis == "COGNITIVE_MD" for rule in explicit.critical_path_rules)
    with pytest.raises(PolicyConfigError):
        dataclasses.replace(explicit, critical_path_rules=(make_critical_path_rule("x/**", "FILE_TREE"),))


def test_pseudonymizer_key_is_32_random_bytes():
    assert len(EphemeralPseudonymizer()._key) == 32
