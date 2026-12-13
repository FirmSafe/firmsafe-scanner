---
spec_version: "0.1"
policy_owner: "firmsafe-maintainers"
window_days: 90
privacy:
  min_distinct_contributors_k: 3
  min_large_prs_n: 3
  contributor_window_days: 180
thresholds:
  large_pr_net_loc: 200
  fast_approval_minutes: 3.0
tiers:
  tier_2_critical:
    paths:
      - "src/firmsafe/**"
      - "scripts/**"
      - "action.yml"
      - "requirements-action.txt"
exclusions:
  bot_authors:
    - "dependabot[bot]"
    - "renovate[bot]"
---
# Review policy for firmsafe

This is the policy that `firmsafe` applies to its own repository. It is also
the example to copy with `firmsafe init-policy`.

## Tier 2: critical code

Changes to the following paths need a review that is more than an approval.

| Module | Paths | Why it is critical |
| --- | --- | --- |
| `src/firmsafe` | `src/firmsafe/**` | The scanner, the pseudonymizer, the metrics and the verifier. A change here can leak personal data, publish suppressed numbers or mislabel a review. |
| `scripts` | `scripts/**` | The standalone verifier entry point that auditors run. |
| `_root` | `action.yml` | The GitHub Action definition. A change here can alter which commands run in customer pipelines. Files in the repository root are reported in the `_root` module. |
| `_root` | `requirements-action.txt` | Hash-pinned dependency list. A change here changes what code is installed in customer pipelines. |

## What a sufficient review looks like

- A change that adds or removes 200 or more lines in one of these modules is
  a large pull request. It needs at least one comment, a change request or a
  review with a written explanation, not only an approval.
- A reviewer should not approve a large change within three minutes of the
  last commit becoming ready for review.
- Pair programming counts as review. Add the `paired` label, or add a
  `Co-authored-by:` trailer that names the person you paired with.

## Files that are not reviewed as Tier 2

Lockfiles and generated files are ignored, using the default list that
firmsafe applies when `exclusions.generated_and_lockfiles` is omitted.
Pull requests from `dependabot[bot]` and `renovate[bot]` are skipped.

## Lower-risk tiers

Documentation (`README.md`, `SPEC.md`, `AGENTS.md`, this file) and the test
suite are ordinary review work. firmsafe does not measure them.
