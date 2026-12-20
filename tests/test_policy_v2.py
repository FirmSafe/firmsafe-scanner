"""COGNITIVE.md version 2 parsing with version 1 backward compatibility."""

from __future__ import annotations

from pathlib import Path

import pytest

from firmsafe import policy
from firmsafe.models import (
    DEFAULT_COPYLEFT_DENY,
    DEFAULT_COPYLEFT_WARN,
    PolicyConfigError,
    YoursIPHygieneConfig,
)
from firmsafe.policy import extract_policy_notes, load_policy, parse_policy_text

REPO_ROOT = Path(__file__).resolve().parents[1]
V2_POLICY = REPO_ROOT / "tests" / "fixtures" / "cognitive_v2.md"


def test_a_v1_policy_keeps_the_same_scan_settings_and_safe_defaults():
    pol = load_policy(REPO_ROOT / "COGNITIVE.md")
    assert pol.spec_version == "0.1"
    assert pol.schema_version == "0.1.0"
    assert pol.mode == "internal"
    assert pol.policy_mode == "explicit"
    assert pol.policy_owner == "firmsafe-maintainers"
    assert pol.window_days == 90
    assert pol.privacy.min_distinct_contributors_k == 3
    assert pol.privacy.min_large_prs_n == 3
    assert pol.privacy.contributor_window_days == 180
    assert pol.thresholds.large_pr_net_loc == 200
    assert pol.thresholds.fast_approval_minutes == 3.0
    assert pol.oversight is not None
    assert pol.oversight.window_days == 90
    assert pol.oversight.compare_previous_window is False
    assert pol.yours_ip_hygiene == YoursIPHygieneConfig()
    assert pol.yours_ip_hygiene.copyleft_deny == DEFAULT_COPYLEFT_DENY
    assert pol.yours_ip_hygiene.copyleft_warn == DEFAULT_COPYLEFT_WARN
    assert pol.lanes == ("oversight", "yours")
    assert pol.context_notes == ""


def test_a_v1_policy_with_custom_values_is_unchanged():
    text = """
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
exclusions:
  bot_authors:
    - "dependabot[bot]"
  generated_and_lockfiles:
    - "**/package-lock.json"
---
# Notes
Free text.
"""
    pol = parse_policy_text(text)
    assert pol.window_days == 120
    assert pol.privacy.min_distinct_contributors_k == 4
    assert pol.privacy.min_large_prs_n == 5
    assert pol.privacy.contributor_window_days == 270
    assert pol.thresholds.large_pr_net_loc == 150
    assert pol.thresholds.fast_approval_minutes == 2.5
    assert pol.critical_path_rules[0].raw_pattern == "services/billing/**"
    assert pol.exclusions.bot_authors == ("dependabot[bot]",)
    assert pol.exclusions.generated_and_lockfiles == ("**/package-lock.json",)
    assert pol.schema_version == "0.1.0"
    assert pol.mode == "internal"


def test_v2_policy_reads_every_key():
    pol = load_policy(V2_POLICY)
    assert pol.schema_version == "0.2.0"
    assert pol.spec_version == "0.2.0"
    assert pol.mode == "internal"
    assert pol.policy_mode == "explicit"
    assert pol.org_profile.region == "EU"
    assert pol.org_profile.sector == "fintech"
    assert pol.org_profile.data_classes == ("pii", "payment_card_or_financial")
    assert pol.org_profile.frameworks == ("ISO_27001_2022", "SOC_2", "GDPR", "DORA")
    assert [rule.raw_pattern for rule in pol.critical_path_rules] == [
        "src/auth/**",
        "src/billing/**",
        "src/payments/**",
        "infra/terraform/**",
    ]
    assert pol.exclusions.generated_and_lockfiles == (
        "**/*.lock",
        "**/migrations/generated/**",
        "tests/**",
    )
    assert pol.window_days == 90
    assert pol.privacy.min_distinct_contributors_k == 3
    assert pol.privacy.min_large_prs_n == 3
    assert pol.privacy.contributor_window_days == 180
    assert pol.thresholds.large_pr_net_loc == 200
    assert pol.thresholds.fast_approval_minutes == 3.0
    assert pol.oversight is not None
    assert pol.oversight.enabled is True
    assert pol.oversight.compare_previous_window is True
    assert pol.oversight.window_days == 90
    assert pol.oversight.large_pr_min_net_loc == 200
    assert pol.oversight.fast_approval_max_min == 3.0
    assert pol.oversight.min_contributors_k == 3
    assert pol.oversight.min_large_prs_n == 3
    assert pol.oversight.contributor_window_days == 180
    assert pol.yours_ip_hygiene is not None
    assert pol.yours_ip_hygiene.enabled is True
    assert pol.yours_ip_hygiene.copyleft_deny == DEFAULT_COPYLEFT_DENY
    assert pol.yours_ip_hygiene.copyleft_warn == DEFAULT_COPYLEFT_WARN
    assert pol.yours_ip_hygiene.check_source_maps is True
    assert pol.safe_compliance is not None
    assert pol.safe_compliance.enabled is True
    assert pol.safe_compliance.trigger_scope == "critical_paths_and_signals"
    assert pol.safe_compliance.max_llm_files_per_pr == 25
    assert pol.safe_compliance.max_diff_chars_per_file == 12000
    assert pol.safe_compliance.post_inline_comments is False
    assert pol.safe_compliance.block_on_severity == "none"
    assert pol.safe_compliance.comment_language == "en"
    assert pol.lanes == ("oversight", "yours")
    assert "auth_guard.py" in pol.context_notes
    assert len(pol.context_notes) <= 2000


def test_v2_policy_defaults_are_safe_when_sections_are_omitted():
    pol = parse_policy_text(
        '---\nschema_version: "0.2.0"\ncritical_paths:\n  - "src/**"\n---\n'
    )
    assert pol.mode == "internal"
    assert pol.window_days == 90
    assert pol.privacy.min_distinct_contributors_k == 3
    assert pol.thresholds.large_pr_net_loc == 200
    assert pol.oversight is not None and pol.oversight.enabled is True
    assert pol.yours_ip_hygiene is not None and pol.yours_ip_hygiene.enabled is True
    assert pol.yours_ip_hygiene.copyleft_deny == DEFAULT_COPYLEFT_DENY
    assert pol.yours_ip_hygiene.copyleft_warn == DEFAULT_COPYLEFT_WARN
    assert pol.safe_compliance is not None and pol.safe_compliance.enabled is False
    assert pol.lanes == ("oversight", "yours")


def test_v2_policy_can_override_deny_and_warn_lists():
    pol = parse_policy_text(
        """---
schema_version: "0.2.0"
critical_paths: ["src/**"]
yours_ip_hygiene:
  copyleft_deny: ["GPL-3.0-only"]
  copyleft_warn: ["MPL-2.0"]
  check_source_maps: false
---
"""
    )
    assert pol.yours_ip_hygiene.copyleft_deny == ("GPL-3.0-only",)
    assert pol.yours_ip_hygiene.copyleft_warn == ("MPL-2.0",)
    assert pol.yours_ip_hygiene.check_source_maps is False


def test_v2_policy_can_select_diligence_and_lanes():
    pol = parse_policy_text(
        """---
schema_version: "0.2.0"
mode: "diligence"
critical_paths: ["src/**"]
lanes: ["oversight", "yours", "safe"]
org_profile:
  frameworks: ["EU_AI_ACT"]
---
"""
    )
    assert pol.mode == "diligence"
    assert pol.lanes == ("oversight", "yours", "safe")
    assert pol.org_profile.frameworks == ("EU_AI_ACT",)


@pytest.mark.parametrize(
    "document",
    [
        '---\nschema_version: "0.3.0"\ncritical_paths: ["src/**"]\n---\n',
        '---\nschema_version: "0.2.0"\nmode: "public"\ncritical_paths: ["src/**"]\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: []\n---\n',
        '---\nschema_version: "0.2.0"\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\nextra: true\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\norg_profile:\n  region: "MARS"\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\norg_profile:\n  frameworks: ["SOC_1"]\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\noversight:\n  min_contributors_k: 2\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\noversight:\n  min_large_prs_n: 2\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\noversight:\n  window_days: 0\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\noversight:\n  enabled: "yes"\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\nsafe_compliance:\n  trigger_scope: "everything"\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\nsafe_compliance:\n  block_on_severity: "low"\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\nsafe_compliance:\n  comment_language: "xx"\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\nyours_ip_hygiene:\n  copyleft_deny: "AGPL-3.0-only"\n---\n',
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\nlanes: ["unknown"]\n---\n',
    ],
)
def test_invalid_v2_policies_raise_policy_config_error(document):
    with pytest.raises(PolicyConfigError):
        parse_policy_text(document)


def test_policy_notes_are_bounded():
    text = "---\nschema_version: \"0.2.0\"\ncritical_paths: [\"src/**\"]\n---\n" + "x" * 5000
    assert len(extract_policy_notes(text)) == 2000
    assert len(parse_policy_text(text).context_notes) == 2000


def test_deeply_nested_policy_yaml_is_a_clean_config_error():
    nested = "[" * 200 + "1" + "]" * 200
    document = (
        '---\nschema_version: "0.2.0"\ncritical_paths: ["src/**"]\n'
        f"extra: {nested}\n---\n"
    )
    with pytest.raises(PolicyConfigError):
        parse_policy_text(document)


def test_rules_file_exists_in_the_package_and_matches_the_checkout_copy():
    from importlib import resources

    packaged = resources.files("firmsafe.rules").joinpath("spdx_policy_defaults.yaml")
    assert packaged.is_file()
    root_copy = REPO_ROOT / "rules" / "spdx_policy_defaults.yaml"
    assert root_copy.is_file()
    assert packaged.read_text(encoding="utf-8") == root_copy.read_text(encoding="utf-8")
    defaults = policy.load_spdx_policy_defaults()
    assert defaults["copyleft_deny"] == DEFAULT_COPYLEFT_DENY
    assert defaults["copyleft_warn"] == DEFAULT_COPYLEFT_WARN
