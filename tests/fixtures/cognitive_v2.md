---
schema_version: "0.2.0"
mode: "internal"
org_profile:
  region: "EU"
  sector: "fintech"
  data_classes:
    - "pii"
    - "payment_card_or_financial"
  frameworks:
    - "ISO_27001_2022"
    - "SOC_2"
    - "GDPR"
    - "DORA"
critical_paths:
  - "src/auth/**"
  - "src/billing/**"
  - "src/payments/**"
  - "infra/terraform/**"
exclusions:
  - "**/*.lock"
  - "**/migrations/generated/**"
  - "tests/**"
oversight:
  enabled: true
  window_days: 90
  compare_previous_window: true
  large_pr_min_net_loc: 200
  fast_approval_max_min: 3
  min_contributors_k: 3
  min_large_prs_n: 3
  contributor_window_days: 180
yours_ip_hygiene:
  enabled: true
  copyleft_deny:
    - "AGPL-3.0-only"
    - "AGPL-3.0-or-later"
    - "GPL-3.0-only"
    - "GPL-3.0-or-later"
    - "GPL-2.0-only"
    - "SSPL-1.0"
  copyleft_warn:
    - "LGPL-3.0-only"
    - "MPL-2.0"
    - "BUSL-1.1"
  check_source_maps: true
safe_compliance:
  enabled: true
  trigger_scope: "critical_paths_and_signals"
  max_llm_files_per_pr: 25
  max_diff_chars_per_file: 12000
  post_inline_comments: false
  block_on_severity: "none"
  comment_language: "en"
---
# Repository Oversight & Compliance Context

Global authentication and audit logging are enforced in src/middleware/auth_guard.py for all /api/v2 routes.
