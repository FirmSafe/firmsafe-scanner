# FirmSafe Scanner

**Find out where large pull requests to critical code are merged without a real review.**

`firmsafe` is an open-source command-line tool and GitHub Action that measures review depth in the directories where a weak review costs the most: payments, authentication, ledgers, migrations. It works from GitHub or GitLab pull/merge request metadata, file paths and the path patterns of `CODEOWNERS` only. It stores no source code, writes no personal data, and ships with a small verifier you can run yourself.

This page documents version 0.2.0.

## Why firmsafe

Most teams track how many pull requests get approved. Few track how much review a large change to critical code actually received. A 600-line change to a payment ledger can be approved 90 seconds after the last push, with no comments, and still count as reviewed.

firmsafe turns that into an aggregate signal for each critical directory:

- **It measures review, not approvals.** It looks for approvals that arrived with no comments, very soon after the last change.
- **It reports on code paths, never on people.** No usernames, emails, commit hashes or pull request numbers appear in any output.
- **It refuses to publish small numbers.** A directory gets metrics only when enough different people contributed and enough large pull requests exist.
- **It makes claims you can check.** A short, standard-library-only verifier inspects every export, and the tool deletes an export that fails.

## How a scan works

1. **Load the policy.** `COGNITIVE.md` lists the critical code paths and the files to ignore.
2. **List merged pull requests.** The scan walks closed pull or merge requests newest first and stops when it passes the lookback window.
3. **Discard diffs immediately.** GitHub and GitLab return each changed file's diff in its response. firmsafe removes the diff and file URLs from each record before doing anything else with it.
4. **Group files into modules.** Each file is matched against the critical code path patterns. Files that match exclusions such as lockfiles are dropped first.
5. **Set aside removals and count copies once.** A change that only removes code does not make a pull request large. Copies of one change across branches are folded into one sample entry.
6. **Apply two thresholds.** Metrics are published for a module only when enough distinct people contributed to it and enough large pull requests touched it.
7. **Compute metrics and risk flags** for the modules that pass both thresholds.
8. **Write and verify.** The scan writes `firmsafe-summary.json`, verifies it, then writes `firmsafe-report.md`.

## Quick start

### Option A: GitHub Actions (recommended)

Add a workflow that runs on demand and on a schedule. The scan needs read access to pull request metadata, nothing more.

```yaml
name: firmsafe-review-depth

on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * 1" # every Monday at 06:00 UTC

permissions:
  contents: read # checks out COGNITIVE.md
  pull-requests: read # all the scan itself needs

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Check out repository
        uses: actions/checkout@<COMMIT_SHA> # actions/checkout, pinned to a commit
        with:
          fetch-depth: 1

      - name: Scan review depth
        uses: FirmSafe/firmsafe-scanner@<FULL_40_HEX_COMMIT> # firmsafe v0.2.0, pinned to a commit
        with:
          policy: COGNITIVE.md
          days: 90
```

The action adds `firmsafe-report.md` to the job summary and uploads the report files as job artifacts, plus `firmsafe-dashboard.html` when `render_html` is on. See [GitHub Action reference](#github-action-reference) for all inputs.

### GitLab CI

Include `templates/firmsafe.gitlab-ci.yml` in a GitLab pipeline. Its `firmsafe_pr_compliance` job runs on merge request events, calls `firmsafe check-pr --provider gitlab --repo "$CI_PROJECT_PATH" --pr "$CI_MERGE_REQUEST_IID" --lanes safe,yours`, then `firmsafe verify-export firmsafe-summary.json`, then `firmsafe render firmsafe-summary.json -o firmsafe-dashboard.html`, and keeps the summary, report and dashboard as artifacts. Set `GITLAB_TOKEN` (or use the CI job token through `CI_JOB_TOKEN`) and, for a self-managed instance, `GITLAB_API_URL` such as `https://gitlab.example.com/api/v4`. Tokens are sent only to the configured API host and are never printed or written to an output.

The dashboard step needs a firmsafe release that has the `render` command. The template's default installs the commit tagged `v0.2.0`, which does not have it, so that step is skipped there. Pin a later release to get the dashboard as a pipeline artifact.

Pin `FIRMSAFE_VERSION` to the full 40-character commit hash of the firmsafe release you are installing; that is the recommended setting because a tag can be moved. A release tag such as `v0.2.0` is also accepted if you prefer it.

### Option B: local command line

You need Python 3.11 or newer and a GitHub token with read access to the repository.

```bash
python -m pip install "git+https://github.com/FirmSafe/firmsafe-scanner@<COMMIT_SHA>"
export GITHUB_TOKEN="$(gh auth token)" # or paste any read-only token
firmsafe init-policy
# Edit COGNITIVE.md so critical_paths lists your critical code path directories.
firmsafe scan --repo OWNER/REPO --days 90
firmsafe verify-export firmsafe-summary.json
```

`python -m firmsafe` does the same thing as the `firmsafe` command.

### Option C: run from a clone, without installing the package

The GitHub Action works this way. The only package installed is a hash-pinned PyYAML.

```bash
git clone https://github.com/FirmSafe/firmsafe-scanner.git
cd firmsafe-scanner
git checkout <COMMIT_SHA>
python -m pip install --require-hashes --only-binary=:all: --no-deps -r requirements-action.txt
PYTHONPATH=src python -m firmsafe scan --repo OWNER/REPO --policy COGNITIVE.md
python scripts/verify_export.py firmsafe-summary.json
```

### Try it on a repository without a policy file

Without a policy file, `--heuristic-critical-paths` scans with three signals that need no setup. When a valid `COGNITIVE.md` exists, it is used instead and these signals do not apply. The signals are tried in this order:

1. **What the repository declares.** The path patterns in a `CODEOWNERS` file (in the repository root, `docs/` or `.github/`) and the restricted file paths of a branch rule that limits where commits may land. The owners named in `CODEOWNERS` are not used for anything and are never stored or written.
2. **What the file tree contains.** One request lists the file tree. No file contents are read. It goes by conventional file names and locations only, and it marks either a whole folder or a single file:

- **Whole folders:** the CI workflow folder (`.github/workflows`); Kubernetes and Helm folders, meaning a folder with a `kustomization.yml` or `.yaml`, a Helm `Chart.yml`, `.yaml` or `Chart.lock`, or any YAML, JSON, Terraform or container file inside a folder named `k8s`, `kubernetes`, `kube`, `helm` or `charts`; and migration folders with at least two files named like `V1__name.sql`, `0001_name.py`, `20261001000000_name.rb`, or a pair of `up.sql` and `down.sql`.
- **Single files:** `Dockerfile`, `Dockerfile.<variant>`, `<name>.Dockerfile`, `docker-compose*.yml` or `.yaml`, `compose*.yml` or `.yaml`, any `*.tf` or `*.tf.json` file, and a `*.k8s.yml`, `.yaml` or `.json`, `*.kubernetes.*` or `*.minikube.*` file outside a Kubernetes or Helm folder. Such a file belongs to the module of the folder that contains it. The rest of that folder is not a critical code path, so code next to a `Dockerfile`, such as authentication under `apps/api/v2`, is still found by the other signals.
3. **Folder keywords.** Folders whose name contains a word such as `auth`, `billing`, `payment`, `ledger`, `migration`, `crypto`, `security`, `infra` or `terraform`. The word is found whatever its letter case, so `Payment`, `AUTH` and `billing` all match. The module keeps the spelling of the repository, for example `src/Shop/Component/Payment`. Only these built-in keywords match in any letter case. A pattern in a `COGNITIVE.md`, a `CODEOWNERS` file or a branch rule matches as it is written.

At most 128 folders and 512 single files from the tree are used, and at most 500 declared paths. The repository root is never treated as one whole folder.

Every module in the results names the signal that found it in its `basis` field.

```bash
firmsafe scan --repo OWNER/REPO --heuristic-critical-paths --days 180
```

When the policy file is missing or invalid and `--heuristic-critical-paths` is set, firmsafe prints a notice and scans with these signals. The output records `policy_mode: "heuristic"` so that nobody mistakes the result for a reviewed policy. Use it to explore, then write a real `COGNITIVE.md`.

A repository without `CODEOWNERS` or without such a branch rule is a normal case. The scan then uses the other two signals. A broad `CODEOWNERS` line such as `* @team` is ignored, because it names a default owner rather than one path. So is any declared path that covers a fifth or more of the files in the repository, such as `packages/` in a monorepo: it is an ownership default, not one critical area.

GitHub allows 60 API requests per hour without a token. A scan needs one request per merged pull request in the lookback window, and up to four more for each pull request that touches critical code path files, so run scans with a token, which allows 5,000 requests per hour. See [Stay within the API budget](#stay-within-the-api-budget).

### Pin the action to a commit

The action reference and examples use `<FULL_40_HEX_COMMIT>`; replace it with the full 40-character commit hash of the release you want to run, never a branch or movable tag. You find it on the release page, or with:

```bash
git ls-remote https://github.com/FirmSafe/firmsafe-scanner.git refs/tags/v0.2.0
```

If the command prints two hashes, use the one followed by `^{}`, which is the commit the tag points to. Add the version number as a comment so that later updates are easy to review:

```yaml
- uses: FirmSafe/firmsafe-scanner@0123456789abcdef0123456789abcdef01234567 # firmsafe v0.2.0
```

## Define a policy with COGNITIVE.md

`COGNITIVE.md` lives at the root of the scanned repository. It starts with a YAML block that firmsafe reads, followed by free text for engineers and auditors.

### Generate a starter policy

```bash
firmsafe init-policy
```

This writes a commented `COGNITIVE.md` to the current directory. Use `--output PATH` for another location, and `--force` to overwrite an existing file.

### Example

```markdown
---
spec_version: "0.1"
policy_owner: "platform-team"
window_days: 90
privacy:
  min_distinct_contributors_k: 3
  min_large_prs_n: 3
  contributor_window_days: 180
thresholds:
  large_pr_net_loc: 200
  fast_approval_minutes: 3.0
critical_paths:
  - "services/billing/**"
  - "services/auth/**"
  - "db/migrations/**"
exclusions:
  bot_authors:
    - "dependabot[bot]"
    - "renovate[bot]"
  generated_and_lockfiles:
    - "**/package-lock.json"
    - "**/pnpm-lock.yaml"
---
# Review policy for this repository

Describe your review rules here in plain language.
```

### Reference

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `spec_version` | string | required | Policy format version. Use `"0.1"`. |
| `policy_owner` | string | required | Team that maintains the policy. Use a team name, never a person's name. |
| `window_days` | integer | `90` | Length of the scan window. `--days` overrides it. |
| `privacy.min_distinct_contributors_k` | integer | `3` | Minimum number of distinct human contributors a module needs before any metric is published. Cannot go below 3. |
| `privacy.min_large_prs_n` | integer | `3` | Minimum number of large critical code path pull requests a module needs in the scan window. Cannot go below 3. |
| `privacy.contributor_window_days` | integer | `180` | Lookback period for counting contributors. Cannot go below 90. |
| `thresholds.large_pr_net_loc` | integer | `200` | Added plus deleted lines in one module that make a pull request large. Must be at least 1. |
| `thresholds.fast_approval_minutes` | number | `3.0` | Approval latency below which an uncommented approval counts as fast. Must be above 0. |
| `critical_paths` | list of strings | required | Path patterns for critical code paths. See [Path patterns](#path-patterns). |
| `exclusions.bot_authors` | list of strings | none | Accounts to always treat as bots. GitHub bot accounts and logins ending in `[bot]` are detected automatically. |
| `exclusions.generated_and_lockfiles` | list of strings | standard lockfile and generated-file patterns | Files that are ignored entirely. When this key is omitted, a standard list of lockfile and generated-file patterns applies. |

The contributor count always looks back at least as far as the scan window.

A policy is invalid, and the scan exits with code 3, when a value is below its floor, a path pattern is malformed, or `critical_paths` is empty.

Version 0.1 and version 0.2 policies both use `critical_paths` at the top level. Describe other code in the free text below the YAML block. firmsafe does not read it.

### Path patterns

Patterns are written with forward slashes and matched against paths relative to the repository root.

| Pattern | Matches | Does not match |
| --- | --- | --- |
| `**` | every file | nothing is excluded |
| `**/auth.py` | `auth.py`, `src/v1/auth.py` | `my_auth.py` |
| `db/**/migration.sql` | `db/migration.sql`, `db/v1/2/migration.sql` | `db_v2/migration.sql` |
| `services/billing/**` | `services/billing/a.py`, `services/billing/x/y.py` | `services/billing2/a.py` |
| `services/*.py` | `services/app.py` | `services/sub/app.py` |

- `*` matches any characters except `/`, within one path segment.
- `?` matches exactly one character other than `/`.
- `**` matches any number of path segments, including none, when it is a whole segment.
- A segment that mixes `**` with other characters, such as `foo**bar`, is invalid.
- Every other character matches itself.

### How files map to modules

Each file in a critical code path belongs to one module, and the report has one row per module. The module's name, `module_path`, is always a directory path such as `services/billing`, never a pattern.

- Exclusions are checked before critical code path patterns. A file that matches an exclusion is ignored entirely.
- The first matching pattern in `critical_paths` decides the module. Put specific patterns before broad ones.
- If the pattern starts with plain directory names, the module is those names. `services/billing/**` gives `services/billing`. `db/**/migration.sql` gives `db`. Patterns that share a leading directory share one module.
- Only directory names count. A pattern that names one file gives the directory that contains it. `src/firmsafe/verify_export.py` gives `src/firmsafe`. A pattern with no plain directory before it, such as `action.yml`, `*.sql` or `**/*.sql`, uses the directory of each matched file.
- If the pattern starts with a wildcard, the module comes from the matched file. `**/migrations/**` matching `apps/core/migrations/001.sql` gives `apps/core/migrations`. A matching file in the repository root gives `_root`.

In heuristic mode, the module is the directory path up to and including the first directory whose name contains the keyword. `services/billing/stripe/charge.py` gives `services/billing`. `auth/jwt.py` gives `auth`. The keyword is found in any letter case, and the module path is written as the repository spells it: `src/Shop/Component/Payment/Controller/Capture.php` gives `src/Shop/Component/Payment`.

When a declared pattern starts with a wildcard and its folder name occurs more than once in a path, firmsafe takes the last place where the pattern's folder names match in a row. `**/migrations/**` matching `migrations/foo/migrations/001.sql` gives `migrations/foo/migrations`.

## Run a scan

### Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--provider github\|gitlab` | `github` | Version control provider to scan. |
| `--repo OWNER/REPO` | `$GITHUB_REPOSITORY` or `$CI_PROJECT_PATH` | Repository to scan. GitLab project paths may include subgroups. |
| `--policy PATH` | `COGNITIVE.md` | Path to the policy file. |
| `--heuristic-critical-paths` | off | Scan without a policy file when it is missing or invalid, using what the repository declares, its file tree and folder keywords. |
| `--days N` | policy `window_days`, then `90` | Scan window in days, from 1 to 366. |
| `--max-api-requests N` | `800` | Hard limit on GitHub API requests for one scan. |
| `--out-json PATH` | `firmsafe-summary.json` | Machine-readable output. |
| `--out-md PATH` | `firmsafe-report.md` | Human-readable report. |
| `--fail-on-high-risk` | off | Exit with code 1 when any module is flagged `HIGH_REVIEW_COMPRESSION`. |
| `--checkpoint-file PATH` | off | Write resumable scan state on exit code 4 and resume from it on the next run. The file is deleted when a scan completes. |
| `--mode internal\|diligence` | policy `mode`, then `internal` | Privacy mode. Diligence mode also requires `--authorize-diligence-export`. |
| `--authorize-diligence-export` | off | Explicitly authorize an aggregate diligence export. Must be combined with `--mode diligence`. |
| `--sbom PATH` | none | SBOM file (CycloneDX or SPDX JSON) for the yours license lane. Repeatable. |
| `--push-receipt` | off | Push the verified export to the configured ledger. Also requires `FIRMSAFE_LEDGER_TOKEN` and an endpoint. |
| `--endpoint URL` | `FIRMSAFE_LEDGER_URL` | Ledger endpoint for `--push-receipt`. `--ledger-endpoint` is an alias. |

These environment variables are read:

| Variable | Meaning |
| --- | --- |
| `GITHUB_TOKEN` | Token for the GitHub API. Optional for public repositories, required for private ones. |
| `GITHUB_API_URL` | GitHub API base URL. Defaults to `https://api.github.com`. GitHub Enterprise Server sets it automatically in Actions. |
| `GITLAB_TOKEN` | Token for the GitLab API, sent as `PRIVATE-TOKEN` only to `GITLAB_API_URL`. Never printed or written. |
| `CI_JOB_TOKEN` | Fallback GitLab job token, sent as `JOB-TOKEN` only when `GITLAB_TOKEN` is unset. |
| `GITLAB_API_URL` | GitLab API base URL. Defaults to `https://gitlab.com/api/v4`; set it for a self-managed instance. |
| `CI_PROJECT_PATH` | Default GitLab project path for `--repo` when `--provider gitlab` is used. |
| `FIRMSAFE_LEDGER_TOKEN` | Opt-in ledger token for `--push-receipt`. Sent only to the configured ledger endpoint and never logged, echoed, stored or exported. |
| `FIRMSAFE_LEDGER_URL` | Default ledger endpoint URL for `--push-receipt` when `--endpoint` is not given. |

The scan verifies its own JSON before it writes the report. If the JSON fails verification, the report is not written and the scan exits with code 2.

When `compare_previous_window` is enabled in a version 2 policy, the scan also reads the previous window of the same length and compares each reported module with it. That reads about twice the pull requests, and every request still counts against `--max-api-requests` and the hourly quota checks.

### Check a pull or merge request

`firmsafe check-pr` checks one pull or merge request, or a local unified diff:

```bash
firmsafe check-pr --repo OWNER/REPO --pr 42 --lanes safe,yours
firmsafe check-pr --local-diff main..HEAD --policy COGNITIVE.md
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--pr NUM` | required unless `--local-diff` is set | Pull or merge request number. |
| `--local-diff PATH_OR_RANGE` | off | Read a unified diff file or a git diff range such as `main..HEAD` without calling a VCS API. |
| `--provider github\|gitlab` | `github` | Version control provider. |
| `--repo OWNER/REPO` | provider environment variable | Repository or project path. |
| `--policy PATH` | `COGNITIVE.md` | Path to the policy file. |
| `--heuristic-critical-paths` | off | Check without a policy file when it is missing or invalid. |
| `--days N` | policy `window_days`, then `90` | Window in days, from 1 to 366. |
| `--lanes safe,yours` | `safe,yours` | Comma-separated lanes to run (`safe`, `yours`, `oversight`). |
| `--post-comments` | off | Post one marker summary comment and inline comments for safe findings after the export passes verification. Comments hold only structured fields: no diff text, model prose or personal data. |
| `--sarif PATH` | off | Write SARIF 2.1.0 findings from structured metadata only. |
| `--max-api-requests N` | `800` | Hard limit on API requests for one check. |
| `--out-json PATH` | `firmsafe-summary.json` | Machine-readable output. |
| `--out-md PATH` | `firmsafe-report.md` | Human-readable report. |
| `--mode internal\|diligence` | policy `mode`, then `internal` | Privacy mode. Diligence mode also requires `--authorize-diligence-export`. |
| `--authorize-diligence-export` | off | Explicitly authorize an aggregate diligence export with `--mode diligence`. |
| `--sbom PATH` | none | SBOM file for the yours lane. Repeatable. |
| `--push-receipt` | off | Push the verified export to the configured ledger. Also requires `FIRMSAFE_LEDGER_TOKEN` and an endpoint. |
| `--endpoint URL` | `FIRMSAFE_LEDGER_URL` | Ledger endpoint for `--push-receipt`. `--ledger-endpoint` is an alias. |

The safe lane sends sanitized diff text only to the model endpoint you configure with `FIRMSAFE_LLM_PROVIDER`, `FIRMSAFE_LLM_MODEL`, `FIRMSAFE_LLM_BASE_URL` and `FIRMSAFE_LLM_API_KEY` (or the cloud provider's own credentials for Bedrock and Vertex). With the safe lane off no diff leaves the runner. The yours lane reads local lockfiles, manifests, SBOM files and source-map configuration only; it makes no network or model calls.

### Push a verified receipt (`sync`)

Receipt sync is off by default. `--push-receipt` on `scan` or `check-pr`, or the explicit `sync` command, runs only when both `--push-receipt` and `FIRMSAFE_LEDGER_TOKEN` are given and an endpoint is configured:

```bash
export FIRMSAFE_LEDGER_TOKEN="<ledger-token>"
firmsafe sync firmsafe-summary.json --endpoint https://ledger.example.test/v1/receipts --push-receipt
firmsafe scan --repo OWNER/REPO --push-receipt --endpoint https://ledger.example.test/v1/receipts
```

| Option | Default | Meaning |
| --- | --- | --- |
| `PATH` (positional) | required | Summary export to verify and send. |
| `--push-receipt` | off | Explicitly enable the receipt push. Required by every sync path. |
| `--endpoint URL` | `FIRMSAFE_LEDGER_URL` | Ledger endpoint URL. `--ledger-endpoint` is an alias. |

The export is verified again before anything is sent. If verification fails, nothing is sent and the export file is deleted (regular files only, never a symbolic link), with exit code 2. Only the exact verified export bytes are POSTed, with the `X-FirmSafe-SHA256` header set to the SHA-256 of those bytes; no other receipt data is added. The ledger token is sent only to the configured endpoint, never logged, echoed, stored or exported, and redirects are refused. Missing `--push-receipt`, token or endpoint exits with code 3; a ledger HTTP or network failure exits with code 4.

### What firmsafe asks GitHub for

All requests are `GET` requests to the GitHub API. Nothing is sent anywhere else.

| Endpoint | What is used from the response |
| --- | --- |
| `/repos/{owner}/{repo}` | The name of the default branch. Only with `--heuristic-critical-paths`. |
| `/repos/{owner}/{repo}/rules/branches/{branch}` | The restricted file paths of branch rules that limit file paths. Only with `--heuristic-critical-paths`. |
| `/repos/{owner}/{repo}/git/trees/{branch}?recursive=1` | File paths only, to find workflow, Kubernetes, Helm and migration folders and single deployment files, and to measure how much of the repository a declared path covers. File contents are never fetched. Only with `--heuristic-critical-paths`. |
| `/repos/{owner}/{repo}/contents/{path}` | The text of `CODEOWNERS`. Only with `--heuristic-critical-paths`, only when the file tree is complete, and only for the `CODEOWNERS` locations the tree shows. |
| `/repos/{owner}/{repo}/pulls` | Merge time, creation time, author account type, labels. |
| `/repos/{owner}/{repo}/pulls/{n}/files` | File name, added and deleted line counts. The diff is discarded on arrival. |
| `/repos/{owner}/{repo}/pulls/{n}/reviews` | Review state and time, body length, reviewer account type. |
| `/repos/{owner}/{repo}/pulls/{n}/comments` | Time of each inline review comment and author account type. |
| `/repos/{owner}/{repo}/issues/{n}/comments` | Time of each comment in the pull request conversation and author account type. The comment text is never read. |
| `/repos/{owner}/{repo}/pulls/{n}/commits` | Commit author and committer dates, whether a commit is a merge, whether it carries a human co-author trailer. |

Pull requests that touch no critical code path file skip the last four requests. The four `--heuristic-critical-paths` requests add at most six requests to a scan, and every one of them counts against `--max-api-requests`. When one of them answers `404` because the file or rule does not exist, the scan continues. Any other error ends the scan with exit code 4.

### Stay within the API budget

The scan makes one request per merged pull request in the lookback window, plus up to four more for each pull request that touches critical code path files. How many pull requests touch critical code path files is known only after their files were read.

- **The window is listed first.** One request per 100 closed pull requests lists the lookback window, before any file, review, comment or commit is fetched. That shows how many merged pull requests the window holds.
- **A long scan is reported before the fetching starts.** When the pull requests in the window may need more requests than are left, firmsafe prints a warning to standard error that starts with `[FIRMSAFE-QUOTA]`. It gives the number of merged pull requests, the requests the scan needs at least and at most, and what is left of each limit:
  - the request budget, `--max-api-requests`;
  - the hourly quota, which GitHub reports in the response headers of the scan's own requests.

  The scan then stops with exit code 4 at the first limit it reaches. The warning tells you whether the scan cannot finish or only may not finish, and whether to raise `--max-api-requests`, to shorten the window with `--days`, or to run the scan when more of the hour's quota is left. The scan is not stopped by the warning; it runs until a limit is reached or all pull requests are read.
- **The quota is read from the response headers** of the scan's own requests. GitHub documents the `x-ratelimit-*` headers of each response as the numbers to rely on, and says that they can differ from its `/rate_limit` endpoint, so firmsafe does not read that endpoint. Only whole numbers are read from these headers. They are used for two checks, on the endpoints that the scan itself uses:
  - **Before any file is fetched**, the scan stops with exit code 4 when the headers report fewer than 50 requests left, or fewer than your `--max-api-requests` value. An API that sends no such headers skips this check; the scan then still stops at the first request the API refuses.
  - **In the warning about a long scan**, as described above.
- **During scanning**, the request count is capped at `--max-api-requests`. Reaching the cap stops the scan with exit code 4.
- **On any HTTP error**, the scan stops immediately. firmsafe never waits and retries, so a run never hangs in a pipeline waiting for a rate limit to reset.
- **On a slow response**, every request has a total time limit of 30 seconds, counted from the start of the request. While the response body is read, the limit is strict: a body that has not fully arrived after 30 seconds stops the scan. Before the body arrives, each wait on the connection and the headers is capped by the 15-second socket timeout and by the total limit, and the total limit is checked as soon as the headers have arrived. A connection or header phase that keeps making slow progress can therefore run past the limit. Fallback: when firmsafe cannot reach the socket of a response, the limit is checked only between chunks of the body, and one wait of up to 15 seconds can run past the limit. In every case the scan stops with exit code 4. Before the body arrives, the message is `GitHub API could not be reached`, except in two cases: a timeout from a wait that was capped by the total limit, and any failure after the limit has already passed. In those two cases the message is `GitHub API response did not arrive within the total time limit`, which is also used when the limit passes while the body is read. While the body is read, a response that arrives a few bytes at a time cannot keep the scan waiting past the limit, apart from that one fallback wait. firmsafe never waits and does not retry.

A busy repository needs a larger limit or a shorter window. For example, `--max-api-requests 2000` is within what a token allows per hour.

### Resume after exit code 4

Large scans can exceed one hour's GitHub quota. Pass `--checkpoint-file .firmsafe-checkpoint.json` and run the same command again later:

```bash
firmsafe scan --repo OWNER/REPO --days 180 --checkpoint-file .firmsafe-checkpoint.json
```

The first run exits with code 4, writes the position it reached, the scan parameters, a checkpoint-scoped pseudonymization key and pseudonymized partial results, and sends no export. The checkpoint keeps the scan settings of the effective policy, including the organisation profile's region, sector and frameworks and the previous-window comparison setting, so the next run continues with the same rules as the first. Free-form policy notes and data classes are not written to the checkpoint: a resume takes them from the requested policy, keeps only a digest of the policy notes to detect changed notes, and refuses a checkpoint whose restored policy differs from the policy given to the command. A heuristic scan may have added critical code paths that it found in the repository; every other setting must be the same. That run validates that the checkpoint matches the repository and policy, continues from the saved position without repeating finished requests, and deletes the checkpoint when the scan completes. The checkpoint holds no account names, commit hashes, pull request titles, file contents or diffs; it is never exported and is written with owner-only permissions. A checkpoint from a different repository or policy, or one written in an older checkpoint format, exits with code 3 instead of resuming with default settings. Delete the file to start a fresh scan instead.

Diffs remain off by default: scans discard every patch and file URL as soon as the response arrives. The safe lane is opt-in for `check-pr`; even then diffs stay in memory only and are never written to an export, report, comment or checkpoint.

## Read the results

### Summary file

`firmsafe-summary.json` contains aggregate numbers and structured findings only. A version 2 policy, `--mode`, or diligence mode writes schema `0.2.0`; a version 1 policy scan keeps writing schema `0.1.0`, which the verifier still accepts. This example shows the schema 0.2.0 structure. The numbers are illustrative.

```json
{
  "schema_version": "0.2.0",
  "generated_at_utc": "2027-01-18T09:00:00Z",
  "scanner_version": "0.2.0",
  "vcs_provider": "github",
  "run_type": "scan",
  "mode": "internal",
  "policy_mode": "cognitive_md",
  "policy_sha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
  "frameworks_active": [
    "ISO_27001_2022",
    "SOC_2",
    "GDPR",
    "DORA"
  ],
  "privacy_policy": {
    "source_code_persisted": false,
    "llm_egress_target": "none",
    "min_contributors_k": 3,
    "min_large_prs_n": 3,
    "contributor_window_days": 180
  },
  "lanes": {
    "safe_compliance": {
      "status": "DISABLED",
      "files_triaged": 0,
      "files_evaluated_by_llm": 0,
      "llm_calls_made": 0,
      "finding_counts": {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
      },
      "findings": []
    },
    "yours_ip_hygiene": {
      "status": "DISABLED",
      "manifests_scanned": 0,
      "sbom_used": false,
      "finding_counts": {
        "COPYLEFT_DENY": 0,
        "COPYLEFT_WARN": 0,
        "UNKNOWN_LICENSE": 0,
        "SOURCE_MAP": 0
      },
      "findings": []
    },
    "oversight": {
      "status": "COMPLETED",
      "window_days": 90,
      "repo_overview": {
        "total_merged_prs_analyzed": 312,
        "bots_and_excluded_prs_skipped": 74,
        "critical_path_merged_prs": 43,
        "critical_path_pr_share_pct": 13.8
      },
      "critical_path_modules": [
        {
          "module_path": "services/billing",
          "status": "REPORTED",
          "basis": "COGNITIVE_MD",
          "large_critical_path_pr_count": 9,
          "folded_duplicate_pr_count": 4,
          "zero_comment_approval_rate": 0.444,
          "fast_uncommented_approval_rate": 0.222,
          "median_last_push_to_approval_min": 4.2,
          "post_first_review_commit_ratio": 0.111,
          "risk_flag": "HIGH_REVIEW_COMPRESSION",
          "drift_delta": {
            "zero_comment_approval_rate_delta": 0.111,
            "median_approval_min_delta": -1.2,
            "direction": "DEGRADING"
          },
          "concentration_risk": "HEALTHY"
        },
        {
          "module_path": "services/payments/ledger",
          "status": "SUPPRESSED_K_ANONYMITY",
          "basis": "COGNITIVE_MD"
        },
        {
          "module_path": "db",
          "status": "SUPPRESSED_LOW_SAMPLE",
          "basis": "COGNITIVE_MD"
        }
      ],
      "diligence_continuity": null
    }
  }
}
```

### Field reference

| Field | Meaning |
| --- | --- |
| `schema_version` | Version of the summary format: `0.2.0` for version 2 policies and explicit modes, `0.1.0` for version 1 policy scans. |
| `generated_at_utc` | Time the scan finished, in UTC. |
| `scanner_version` | Version of the scanner that wrote the export. |
| `vcs_provider` | `github` or `gitlab`. |
| `run_type` | `scan`, `pr_check` or `local_diff`. |
| `mode` | `internal` by default. `diligence` only with `--mode diligence` and `--authorize-diligence-export`. |
| `policy_mode` | `cognitive_md` for a `COGNITIVE.md` policy, `heuristic` for built-in patterns. |
| `policy_sha256` | SHA-256 of the policy file bytes, or of the effective policy mapping in heuristic mode. |
| `frameworks_active` | Frameworks declared in the policy's `org_profile.frameworks`. |
| `privacy_policy.source_code_persisted` | Always `false`. |
| `privacy_policy.llm_egress_target` | `none`, or the customer model provider when the safe lane sent sanitized diff text. |
| `privacy_policy.min_contributors_k`, `min_large_prs_n`, `contributor_window_days` | The three thresholds that were applied. |
| `lanes.safe_compliance` | Status, file and model call counts, severity counts and structured findings (`finding_id`, `control_id`, `signal_category`, `severity`, `confidence`, `module_path`, `file_path`, `line_number`, `framework_clauses`, `deal_consequence_tag`). No model prose or rationale is stored. |
| `lanes.yours_ip_hygiene` | Status, manifest count, `sbom_used`, rule counts and structured findings (`rule_id`, `severity`, `manifest_path`, `package_name`, `package_version`, `spdx_id`, `deal_consequence_tag`). |
| `lanes.oversight.window_days` | Scan window that was used. |
| `lanes.oversight.repo_overview.total_merged_prs_analyzed` | Merged pull requests written by people in the scan window, with at least one file left after exclusions. |
| `lanes.oversight.repo_overview.bots_and_excluded_prs_skipped` | Pull requests in the scan window skipped because a bot wrote them or every changed file matched an exclusion. |
| `lanes.oversight.repo_overview.critical_path_merged_prs` | Of the analyzed pull requests, those that changed at least one critical code path file. |
| `lanes.oversight.repo_overview.critical_path_pr_share_pct` | `critical_path_merged_prs` as a percentage of `total_merged_prs_analyzed`. |
| `lanes.oversight.critical_path_modules` | One entry per critical code path module touched by a merged pull request written by a person during the contributor window (at least 180 days). Numbers are computed only from pull requests inside the scan window, so a module touched only by older pull requests appears as suppressed. |
| `critical_path_modules[].module_path` | Directory path of the module. |
| `critical_path_modules[].status` | `REPORTED`, `SUPPRESSED_K_ANONYMITY` or `SUPPRESSED_LOW_SAMPLE`. See [Suppressed modules](#suppressed-modules). |
| `critical_path_modules[].basis` | What found the module: `COGNITIVE.md` (`COGNITIVE_MD`), a `CODEOWNERS` file (`CODEOWNERS`), a branch rule (`BRANCH_RULE`), the file tree (`FILE_TREE`) or a folder keyword (`KEYWORD`). When more than one found it, the best-founded one is named. |
| `critical_path_modules[].drift_delta` | Change against the previous window (`zero_comment_approval_rate_delta`, `median_approval_min_delta`, `direction`: `IMPROVING`, `STABLE` or `DEGRADING`), or `null` when comparison is off or the previous report was suppressed. |
| `critical_path_modules[].concentration_risk` | `HEALTHY` or `MODERATE_CONCENTRATION` when one pseudonymous contributor's share of module participation is above 70%. Only reported modules carry it. |
| `lanes.oversight.diligence_continuity` | Always `null` in internal mode. In diligence mode, aggregate counts only: `single_maintainer_module_count`, `unowned_critical_path_module_count` and `modules_by_concentration_bucket`. |

### Drift comparison and diligence mode

When a version 2 policy sets `oversight.compare_previous_window: true`, the scan reads the previous window of the same length and compares each reported module's zero-comment approval rate and median approval latency with it. A module that was suppressed in the previous window has no delta, so small-sample suppression is never worked around. The extra pull requests count against `--max-api-requests` and the quota checks.

Diligence mode is opt-in for deal-readiness summaries. Both flags are required: `firmsafe scan --mode diligence --authorize-diligence-export`. It exports the same oversight and lane findings plus aggregate continuity counts (single-maintainer modules, unowned critical code path modules and how many modules fall in each concentration bucket). It never exports account names, individual scores, data about one person or a module ranking. Omitting either flag, or passing `--authorize-diligence-export` without `--mode diligence`, exits with code 3.

### What the metrics count

| Term | Meaning |
| --- | --- |
| Large critical code path pull request | A merged pull request written by a person whose files in one module total at least `large_pr_net_loc` added and deleted lines, with more than one added line per 100 deleted lines. Copies then count once, as explained below. |
| Human approval | An `APPROVED` review from a person other than the pull request author, submitted before the merge. |
| Substantive feedback | A comment from a person other than the author, whether it is an inline review comment or a comment in the conversation of the pull request. Or a review from a person other than the author that requests changes, has a comment state, or has a body of at least 25 characters that is not a stock phrase. |
| Paired pull request | A pull request with a `paired`, `pair-programmed`, `mob` or `mob-programmed` label, or with a commit whose `Co-authored-by:` trailer names a person rather than a known AI coding tool. |
| Ready for review | For each commit, the later of the time it was authored and the time the pull request was opened. A commit written on Friday and opened as a pull request on Monday counts as Monday. |

Stock phrases are `lgtm`, `looks good to me`, `looks good`, `approved`, `ship it` and `good to merge`. Known AI coding tools include Claude, Copilot, Cursor, ChatGPT, Gemini, Codeium, Windsurf, Aider and Devin.

### Copies and removals

Two rules keep a branch port or a large cleanup from looking like a separate, weakly reviewed change. Both use only the file paths and line counts that the scan already has.

- **A removal is not a large review sample.** A pull request qualifies only when its module has more than one added line per 100 deleted lines. Zero additions also fail this test. The boundary catches a removal with a small mechanical edit, not just a file deletion.
- **Copies of one change count once.** Two qualifying pull requests are copies when their complete file lists, statuses and line counts are identical. This works even when another person carries the patch. When those statistics differ, they are copies only when the same person wrote both pull requests and one pull request's complete set of changed file paths contains the other's. That second rule allows a port to gain or lose branch-specific files.

Every pull request connected by these comparisons forms one change. The change keeps the review evidence of the earliest pull request opened for it; ties use the earliest merge time and then the canonical file statistics. A later port with an uncommented approval therefore cannot replace the original review history.

| Metric | Definition |
| --- | --- |
| `large_critical_path_pr_count` | Number of distinct large critical code path changes in the module during the scan window, after removals are excluded and copies are folded. Always 3 or more in a reported module. |
| `folded_duplicate_pr_count` | Number of qualifying pull requests that were folded into other changes in this module. For example, `large_critical_path_pr_count: 3` and `folded_duplicate_pr_count: 4` mean seven qualifying pull requests represented three changes. |
| `zero_comment_approval_rate` | Share of the distinct changes that received a human approval but no substantive feedback, and were not paired. |
| `fast_uncommented_approval_rate` | Share of the distinct changes whose latest human approval came less than `fast_approval_minutes` after the last commit was ready for review, with no substantive feedback and no pairing. |
| `median_last_push_to_approval_min` | Median number of minutes between the last commit ready for review and the latest human approval, across distinct changes that had both. `null` when none did. |
| `post_first_review_commit_ratio` | Share of distinct changes with at least one ordinary commit authored after the first substantive feedback. Merge commits do not count. |

Ratios are rounded to three decimal places. The median is rounded to one.

Commits stamped up to one minute after an approval still count as commits made before the approval. This absorbs small clock differences between GitHub's commit and review timestamps.

### Risk flags

Every reported module gets one flag. The thresholds are starting points to tune, not industry benchmarks.

| Flag | Condition |
| --- | --- |
| `HIGH_REVIEW_COMPRESSION` | Any of: zero-comment approvals in 35% or more of distinct large changes, fast uncommented approvals in 20% or more, or commits after review in fewer than 15%. |
| `MODERATE_REVIEW_COMPRESSION` | Not high, and any of: zero-comment approvals in 20% or more of distinct large changes, or commits after review in fewer than 30%. |
| `HEALTHY_OVERSIGHT` | None of the above. |

### Suppressed modules

A module gets no metrics unless it passes two checks, in this order:

| Status | Reason |
| --- | --- |
| `SUPPRESSED_K_ANONYMITY` | Fewer than `min_distinct_contributors_k` distinct people wrote, reviewed or commented on the module's pull requests during the contributor window. |
| `SUPPRESSED_LOW_SAMPLE` | Fewer than `min_large_prs_n` large critical code path pull requests touched the module during the scan window. |

A suppressed module lists only `module_path`, `status` and `basis`. Its contributor count, its number of distinct changes, its folded-copy count and all rates are left out, so a reader cannot work back to a number that describes one or two people or pull requests.

With the default 90-day window, many modules in a mid-sized repository are suppressed for a small sample. A longer window, for example `--days 180`, gives the metrics more pull requests to work with.

### Report

`firmsafe-report.md` is a one-page summary for engineering leaders and auditors:

1. **Run details and privacy notice.** The window, modes, provider, policy mode, pull request counts, and what firmsafe does with personal data.
2. **Module table.** One row per module with its path, what found it (`Found by`), the number of distinct large changes and copied pull requests folded, each review metric, the risk flag, concentration risk, drift against the previous window, or the reason it was suppressed. A short list above the table explains the `Found by` values in plain words, and a note below explains copy folding and removals.
3. **Continuity aggregate.** Only in diligence mode: the aggregate counts described under [Drift comparison and diligence mode](#drift-comparison-and-diligence-mode).
4. **Lane findings.** License and source-map findings from the yours lane, and structured compliance findings from the safe lane. Model rationale and remediation prose are never written to the export or the report; they are not stored at all.
5. **SOC 2 crosswalk.** See [SOC 2 crosswalk](#soc-2-crosswalk).
6. **Next step.** For each module flagged `HIGH_REVIEW_COMPRESSION`, the report suggests a 30-minute voluntary pairing exercise run without AI assistance, to check whether the team's runbooks cover the module.

Directory names are escaped before they go into the table, so a name containing `|` or `<` cannot break the table or inject markup. `--sarif PATH` writes the same structured findings as SARIF 2.1.0.

## Render a zero-egress browser viewer

`firmsafe render` compiles one or more verified `firmsafe-summary.json` receipts into one self-contained HTML dashboard. It reads schema `0.1.0` and `0.2.0` receipts, embeds the control catalog, and makes no network or model call. No new runtime dependency is added: the viewer uses the Python standard library only and reads the catalog through the existing PyYAML rule loader. Python 3.11 or newer.

```bash
# 1. Standard single-receipt render (post-scan or post-PR check)
firmsafe render firmsafe-summary.json -o firmsafe-dashboard.html

# 2. Longitudinal multi-receipt render (directory or shell-expanded glob of historical runs)
firmsafe render ./receipt-history/*.json -o firmsafe-timeline.html --title "Acme Payments · Q4 Audit Window"

# 3. Instant live demonstration presets (verified synthetic history; optional browser open)
firmsafe render --demo fintech -o firmsafe-demo.html --open
firmsafe render --demo ai-saas -o firmsafe-ai-demo.html
firmsafe render --demo diligence -o firmsafe-diligence-demo.html

# 4. Emit the empty zero-egress dropzone shell for hosting at https://firmsafe.io/viewer
firmsafe render --empty-shell -o dist/viewer/index.html
```

| Option | Default | Meaning |
| --- | --- | --- |
| `RECEIPT...` | required unless `--demo` or `--empty-shell` | Receipt files or directories. Directories are scanned non-recursively for `*.json` files. |
| `-o`, `--output PATH` | `firmsafe-dashboard.html` | Destination HTML path, or `-` to write the HTML to standard output. |
| `--title TEXT` | `FirmSafe Verification & Governance Report` | Plain-text title shown in the page header, at most 120 characters. Control characters are replaced and the title is truncated. |
| `--demo [fintech\|ai-saas\|diligence]` | off (`fintech` when no value follows) | Render one of the deterministic synthetic presets. Cannot be combined with receipt paths or `--empty-shell`. |
| `--empty-shell` | off | Render an empty dropzone viewer page with no preloaded receipts. Cannot be combined with receipt paths or `--demo`. |
| `--no-benchmark-overlay` | off | Hide the public benchmark reference line on review-depth charts. |
| `--open` | off | Open the written file in the default browser through its local `file:///` URI. Ignored when `CI` is set or when the output is `-`. |

### What the page contains and never contains

The page contains receipt data only: aggregate metrics, structured findings, control-catalog descriptions and clauses, and each verified receipt's canonical JSON, source filename and SHA-256. It never contains source code, diffs, secrets, account names, email addresses, commit hashes or pull request numbers. It makes zero requests to any server: no external scripts, style sheets, fonts, images, analytics or telemetry. The same zero-egress policy applies on `file://`, on a hosted page and after a receipt is dropped into the browser.

Every input receipt passes the same deterministic verifier before rendering. The dashboard embeds only verified receipts. When a receipt is dropped into the page later, the in-browser verifier mirror checks the schema, forbidden keys and values, privacy floors and SHA-256 digest before rendering it, using `crypto.subtle` when available and an embedded SHA-256 fallback otherwise.

### Page policy that locks the page

The Content-Security-Policy `<meta>` tag is the first child of `<head>`:

```text
default-src 'none'; script-src 'sha256-<hash of the exact script text>'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'
```

It blocks `fetch()`, `XMLHttpRequest`, WebSockets, beacons, external images, fonts, scripts and frames. The single executable script is locked by the base64 SHA-256 digest of its exact text; event-handler attributes and injected scripts cannot run. Receipt JSON is embedded in an inert `application/json` data block with `<`, `>`, `&` and line separators escaped so a string containing `</script>` cannot break out, and the JSON parses back losslessly. Style is inline because the style sheet is embedded; scripts are not allowed inline.

### Exit codes for `render`

| Code | Meaning |
| --- | --- |
| 0 | The dashboard HTML was written. A valid page whose latest receipt has every module suppressed is still code 0, with one notice line on standard error. |
| 2 | An input receipt failed verification. No output file is written, and no partial file is left behind. Only fixed rule IDs and structural paths are printed, never receipt values. |
| 3 | A configuration or usage error: missing input path, a directory with no `*.json` receipts, invalid or conflicting flags such as two modes at once, an output that could not be written, or a receipt that is not valid JSON. |

Exit code 2 keeps one meaning for every command: verification failed. A dashboard whose latest receipt has every module suppressed is still a valid page, so it is written and the command exits 0 with a notice.

### Demo presets and the empty shell

The three demo presets each build six chronological synthetic receipts over six weeks and pass the verifier. Every demo page shows a persistent top ribbon: `SYNTHETIC DEMO DATASET · NO LIVE REPOSITORY DATA · VERIFIED SCHEMA 0.2.0`.

- `fintech` (default): a payments team on GitLab shows review compression, a log-retention finding and an AGPL dependency, then remediation, resolved diffs and privacy-suppressed small modules.
- `ai-saas`: a GitHub AI product shows unredacted prompt routing, an automated action without a human override and an exposed production source map.
- `diligence`: a founder-authorized diligence run unlocks the continuity panel, chain-of-title license flags and deal-consequence tags.

`firmsafe render --empty-shell -o dist/viewer/index.html` writes the viewer with no preloaded receipts. It embeds one verified synthetic fintech demo set under `demo_bundle`, so its "Load Synthetic Demo" button works without any network access. That page is the drop-in `/viewer` shell for a hosted viewer.

Because browsers ignore `frame-ancestors` in a `<meta>` policy, the host that serves the page must add these two HTTP response headers:

```text
Content-Security-Policy: frame-ancestors 'none'
X-Content-Type-Options: nosniff
```

## Verify the export yourself

You do not have to trust the scanner. A separate verifier reads the export and checks that it contains nothing but aggregate numbers and structured findings. It accepts both schema versions: `0.1.0` and `0.2.0`.

```bash
python scripts/verify_export.py firmsafe-summary.json
```

```text
[FIRMSAFE-VERIFY-PASS] verifier=0.2.0 sha256=<digest of the verified file bytes>
```

`firmsafe verify-export PATH` runs the same checks and accepts `--keep-on-fail`. `firmsafe sync PATH --push-receipt --endpoint URL` runs the same checks again and pushes a passing receipt to the ledger when `FIRMSAFE_LEDGER_TOKEN` is set; see [Push a verified receipt](#push-a-verified-receipt-sync). The `sha256` value is the hash of the verified file bytes, so a published receipt can be reproduced with `sha256sum`.

The verifier uses only the Python standard library and runs on Python 3.10 or newer with no packages installed. It is small enough to read in a few minutes. It checks:

- **Exact key lists.** Every object may contain only the keys of its kind, and required keys must be present.
- **Types and floors.** Numbers must be numbers, integers must be integers and not `true` or `false`, thresholds and counts must respect their minimums (3 for a reported change count, 0 for folded copies), and a suppressed module must not carry any count.
- **Allowed values.** Statuses, risk flags, modes and policy modes must be one of the documented values, and paths must be plain paths.
- **Forbidden keys.** In schema 0.2.0 no key anywhere may be named `patch`, `diff`, `raw_url`, `source`, `snippet`, `code`, `rationale`, `author`, `username`, `reviewer`, `email`, `commit_sha`, `commit_hash`, `pr_number`, `mr_iid`, `title` or `body`.
- **No identifiers, secrets or code.** Every string is scanned for line breaks, email addresses, `@handles` at the start of a value or after whitespace, 40- and 64-character hexadecimal digests such as commit hashes, secret prefixes such as `AKIA`, `ghp_`, `glpat-`, `sk_live_` and `-----BEGIN`, and diff or code markers such as `@@`, `diff --git`, `def`, `function`, `SELECT`, `import`, braces and semicolons. In schema 0.2.0 two value exceptions apply: `policy_sha256` and safe `finding_id` may hold their 64-character digests; a scoped package name such as `@scope/pkg` is allowed in a yours license finding; and an oversight `module_path` may contain `@` (for example a folder below an npm scope or a route folder). Curly braces in a module path may hold route placeholders such as `{id}` or `{session_id}`, meaning a brace pair around 1 to 64 letters, digits, `_`, `.` or `-`; any other brace is still refused as code, and a digest, email address, handle or code inside, next to or split over placeholders is still caught. The schema 0.1.0 rules keep their original stricter handle rule for module paths.
- **Suppressed modules carry no numbers.** A module with a suppressed status must not have a count, a rate or a flag.
- **Mode invariants.** Internal mode requires k and N of at least 3, a null `diligence_continuity` and no diligence data. Diligence mode allows only the aggregate counts and concentration buckets in `diligence_continuity`; identifiers are still refused. Diligence data in an internal export is deleted and reported as a verification failure.

When a check fails, the verifier:

- prints one line to standard error, such as `[FIRMSAFE-VERIFY-FAIL] rule=RULE_FORBIDDEN_EMAIL path=$.critical_path_modules[0].module_path`,
- deletes the export file, unless `--keep-on-fail` is given,
- exits with code 2.

The failure line names the rule and the location of the problem. It never repeats the offending text, so the log cannot leak what the verifier just caught.

## Exit codes

| Code | Name | Meaning | What to do |
| --- | --- | --- | --- |
| 0 | `EXIT_OK` | The scan, check or render and the verification succeeded. | Read the report or dashboard. |
| 1 | `EXIT_HIGH_RISK` | The run and verification succeeded, and `--fail-on-high-risk` (or the policy's `block_on_severity` for `check-pr`) found a blocking risk or severity. | Read the report. |
| 2 | `EXIT_VERIFY_FAIL` | The export failed verification and was deleted, unless `verify-export` was run with `--keep-on-fail`; for `render`, no dashboard is written. | Note the rule name in the failure line and report it. |
| 3 | `EXIT_CONFIG_ERROR` | Invalid options, a missing or invalid policy, a threshold below its floor, diligence mode requested without both `--mode diligence` and `--authorize-diligence-export`, a ledger push requested without `--push-receipt`, endpoint or `FIRMSAFE_LEDGER_TOKEN`, an unreadable file, or a `render` input path that is missing, empty or not valid JSON. | Fix the command line or `COGNITIVE.md`. |
| 4 | `EXIT_API_BUDGET` | The GitHub or GitLab quota was too low or a rate limit was reported, the request budget (`--max-api-requests`) was exhausted, a response did not arrive within the time limit, the API returned an error, the configured model endpoint failed, or the ledger request failed. The one exception is a `404` from optional discovery requests when the file or rule does not exist: the scan continues. When `--checkpoint-file` is set, the scan position is saved before exiting. | See [Troubleshooting](#troubleshooting). |

## Privacy and security

### Does firmsafe read our source code?

GitHub and GitLab include each changed file's diff in their responses. By default firmsafe removes the diff and the file URLs from each record as soon as the response arrives, before anything else looks at it. Only the file name and the added and deleted line counts remain. Only when the safe lane is explicitly enabled (`--lanes safe,...`) may a diff stay in memory for that run: sensitive files are dropped, secrets and high-entropy tokens are replaced, and only sanitized diff text may be sent to the model endpoint you configured. No diff is ever written to an export, report, comment or checkpoint.

The yours lane reads local lockfiles, manifests, SBOM files (including `--sbom PATH`) and source-map configuration files. It makes no network or model calls and exports only structured finding fields, never file contents. License checks normalize known license ids, aliases and common registry names such as `Ruby`, `Commercial` and `Apache License (2.0)` to canonical identifiers, while unknown or malformed registry text stays `UNKNOWN_LICENSE` and is never echoed. An `OR` dual license is classified branch by branch, and a copyleft branch is reported even when another branch is permissive or commercial.

With `--heuristic-critical-paths`, firmsafe also lists the file tree. It reads file paths only and never fetches file contents. The only file whose text it reads is `CODEOWNERS`, and it keeps only the path patterns from it.

The scan also receives the text of comments, review bodies and commit messages, because it needs the length of a review body and a yes or no on co-author trailers. The text of a comment is never looked at. Only lengths, flags and timestamps remain. None of this text is written to disk, printed or logged.

### What leaves our environment?

By default, only `GET` requests to the configured GitHub or GitLab API host, listed in [What firmsafe asks GitHub for](#what-firmsafe-asks-github-for) and the GitLab endpoint notes above. When the safe lane is on and you configure a provider, sanitized diff text goes only to the model endpoint you configured with `FIRMSAFE_LLM_PROVIDER`, `FIRMSAFE_LLM_MODEL`, `FIRMSAFE_LLM_BASE_URL` and `FIRMSAFE_LLM_API_KEY` (or the cloud provider's own credentials for Bedrock and Vertex). When `--push-receipt` and `FIRMSAFE_LEDGER_TOKEN` are given, the verified export bytes and the `X-FirmSafe-SHA256` header go only to the configured ledger endpoint. firmsafe has no telemetry, crash reporting or update check, and never contacts firmsafe.io or any other host. Each token or key is sent only to its own configured API, model or ledger host and is never printed, logged or written to an export; redirects to another host are refused.

### What does it write?

`firmsafe-summary.json` and `firmsafe-report.md` at the paths you choose, plus `--sarif PATH` when you ask for it. `firmsafe init-policy` writes `COGNITIVE.md` only when you run that command. When you pass `--checkpoint-file PATH`, a scan writes that one checkpoint file on exit code 4 and deletes it when a scan completes; it is never an export. When you pass `--post-comments`, structured comment text is sent to the pull or merge request only after the export passed verification, and never contains diff text, model prose or personal data. firmsafe writes no other cache, state or log files. The verifier deletes the summary file when it fails.

### Which token does the scan need?

Read access to pull request metadata. In GitHub Actions, `pull-requests: read` is enough. The workflow also needs `contents: read` to check out `COGNITIVE.md`. For a local scan, any token that can read the repository works. A token for a private repository can read its code, so firmsafe could too, but it only calls the endpoints listed above.

### How can I check these claims?

- Read `src/firmsafe/verify_export.py` and run `scripts/verify_export.py` on every export.
- The GitHub Action installs one package, PyYAML, from `requirements-action.txt` with hash checking.
- The test suite blocks all network access and covers the diff removal, the export checks and the exit codes.

### Does it work with GitHub Enterprise Server?

Yes, when the API host is reachable. Set `GITHUB_API_URL` to its API base URL, such as `https://github.example.com/api/v3`. GitHub Enterprise Server sets the variable automatically in Actions.

### Does it support GitLab, Bitbucket or CSV exports?

GitLab is supported with `--provider gitlab` for `scan` and `check-pr`, for GitLab.com and self-managed instances through `GITLAB_API_URL`. Like the GitHub client, the GitLab provider discards diffs immediately unless the safe lane is explicitly enabled, pseudonymizes logins and commit SHAs in volatile memory, sends the token only to the configured API host, and exits with code 4 immediately on `RateLimit-Remaining`, `Retry-After` or HTTP rate limits without waiting. Bitbucket and CSV exports are not supported. See [Roadmap](#roadmap).

## Works councils and personal data

firmsafe was designed for repositories used by employees, including in organizations with a works council.

- **The outputs contain no personal data.** They hold no usernames, email addresses, commit hashes or pull request numbers.
- **Identifiers are processed transiently.** Account names are replaced with keyed hashes from a random per-run secret so that people can be counted without being named. The hashes and the secret are discarded when the process exits.
- **Small groups are protected.** Metrics appear only for modules with at least three distinct contributors and three large pull requests. The number of contributors is never published.
- **The report is about code paths.** Do not use it to rank, evaluate or discipline individuals. People who already know a team can sometimes guess who worked on a module, so suppression is not a guarantee of anonymity.
- **Diligence mode is explicit and aggregate-only.** It requires both `--mode diligence` and `--authorize-diligence-export`. It adds aggregate continuity counts only: no account names, no data about a single person and no ranking.

The hashes make identifiers pseudonymous, not anonymous. Because nothing is stored, firmsafe persists no personal data, but a scan still processes personal data in memory while it runs. The organization running the scan is responsible for that processing. Ask your data protection officer or works council before running firmsafe on employee repositories. This section is engineering guidance, not legal advice.

## SOC 2 crosswalk

The report maps firmsafe's outputs to two versions of the AICPA Trust Services Criteria used in SOC 2 examinations:

- **CC8.1, Change management**, in the criteria in use today (2017 criteria with 2022 revised points of focus).
- **CC7.1 to CC7.3 and CC8.1** in the AICPA's proposed 2027 criteria. The [exposure draft](https://www.aicpa-cima.com/resources/download/aicpa-exposure-drafts-proposed-2027-soc-2-trust-services-criteria-and-description-criteria) published in October 2026 splits change management into three criteria: for infrastructure, for acquired software and for internally developed software. Its CC8.1 covers third-party components, including AI models and APIs.

The proposed criteria are not final. The AICPA asked for comments through January 15, 2027, and the numbering and wording may change.

The crosswalk helps conversations with auditors, who may want evidence that changes to critical code are reviewed before they are deployed. Running firmsafe does not make an organization compliant with SOC 2 or any other framework.

## GitHub Action reference

The action runs the scan, then runs the standalone verifier as a separate step, then publishes the results.

| Input | Default | Meaning |
| --- | --- | --- |
| `github-token` | `${{ github.token }}` | Token for the GitHub API. |
| `gitlab-token` | `` | Token for the GitLab API when `provider` is `gitlab`. |
| `repo` | `${{ github.repository }}` | Repository to scan, as `OWNER/REPO`. |
| `provider` | `github` | Version control provider: `github` or `gitlab`. |
| `policy` | `COGNITIVE.md` | Path to the policy file, relative to the workspace. |
| `heuristic-critical-paths` | `false` | `true` to scan without a policy file when it is missing or invalid. The scan then uses what the repository declares, its file tree and folder keywords. |
| `days` | `90` | Scan window in days, from 1 to 366. |
| `max-api-requests` | `800` | Hard limit on GitHub API requests. |
| `out-json` | `firmsafe-summary.json` | Path of the summary file, relative to the workspace. |
| `out-md` | `firmsafe-report.md` | Path of the report, relative to the workspace. |
| `fail-on-high-risk` | `false` | `true` to fail the job when a module is flagged `HIGH_REVIEW_COMPRESSION`. |
| `checkpoint-file` | `` | Checkpoint file path for resuming a scan after exit code 4. |
| `mode` | `` | Privacy mode: `internal` or `diligence`. |
| `authorize-diligence-export` | `false` | `true` to authorize an aggregate diligence export with `mode: diligence`. |
| `sbom` | `` | Path to an SBOM file for the yours lane. |
| `push-receipt` | `false` | `true` to push the verified export to the configured ledger. |
| `endpoint` | `` | Ledger endpoint URL for `push-receipt`. |
| `ledger-endpoint` | `` | Ledger endpoint URL for `push-receipt` (alias of `endpoint`). |
| `ledger-token` | `` | Ledger token for `push-receipt`; pass it from a repository secret. |
| `render_html` | `true` | `true` to render the verified summary into `firmsafe-dashboard.html` right after verification and upload it as an artifact. |

The action also exposes the output `dashboard_path`, the path of the rendered dashboard when `render_html` is `true`.

- The report is appended to the job summary.
- The verification runs as its own step, also when the scan step failed, so its result is visible in the log.
- When `render_html` is `true`, the dashboard is rendered from the summary right after the verification step, and its path is exposed as `dashboard_path`.
- The report is appended to the job summary and both files are uploaded as job artifacts whenever the scan wrote an export that passed verification. This includes a run where `fail-on-high-risk: true` fails the job because a module is high risk: the job fails, and the report is still published. When `render_html` is `true`, `firmsafe-dashboard.html` is uploaded too.
- When the export fails verification, nothing is published, and the verification step fails the job. A scan that stops before it writes an export, for example with exit code 4, publishes nothing.
- The action installs one package, PyYAML, with hash checking. The verification step needs no installed package.
- Inputs are passed to the scan through environment variables, not typed into the shell, so an input cannot run commands.
- Ledger sync stays off unless `push-receipt: true`, `ledger-token` (from `${{ secrets.FIRMSAFE_LEDGER_TOKEN }}`) and `ledger-endpoint` are all given. The token is never printed or uploaded.
- Run the workflow on a schedule or by hand. It reads merged pull requests, so it does not need to run on every push.

## Limitations

- **Copy folding is a metadata rule.** It does not read patches or branch names. Independent pull requests with identical file statistics, or by one author with nested file sets, can be folded by mistake; a heavily rewritten port can also remain separate. The reported folded count makes the first case visible.
- **Approval latency is not time spent reviewing.** firmsafe measures the gap between the last commit and the approval. A reviewer who reads a change carefully and approves it soon after the final small fix looks the same as a reviewer who did not read it.
- **Push times are inferred.** GitHub's API does not report when a commit was pushed. firmsafe uses the commit author time and the pull request creation time.
- **Pairing needs a signal.** Pair programming is recognized only by labels and co-author trailers. Unmarked pair work is not recognized.
- **Every comment counts the same.** A comment from a person other than the author counts as feedback, whether it is an inline review comment or a comment in the conversation, however short it is. firmsafe does not read the comment and cannot tell a question from a note such as "done".
- **Only merged pull requests are analyzed.** Open and closed-unmerged pull requests are ignored.
- **Buckets follow the policy.** A broad pattern listed before specific ones merges several areas into one module. With `--heuristic-critical-paths`, a broad `CODEOWNERS` pattern such as `src/` covers everything under it, so folder keywords inside it are not reported separately.
- **Heuristic signals are a starting point.** The declared and file tree signals both need a complete file tree of at most 100,000 files. When GitHub truncates the tree listing of a very large repository, or the tree cannot be read, neither is used and only the folder keywords remain. Write a `COGNITIVE.md` for a reviewed policy.
- **firmsafe does not read code by default.** It cannot judge whether a review was competent or whether comments were resolved. The optional safe lane reads sanitized diff text only to check the control catalog with your configured model.
- **Only GitHub and GitLab.** Other forges and CSV exports are not supported yet.
- **The Action has not run on GitHub's servers.** Its definition is checked offline only. Every scan result published so far was made with the command-line tool.
- **No benchmark with version 0.2.0.** No scan of a public repository has been run with this version. The risk thresholds are starting points to tune, not measured values.
- **The dashboard was not opened in a real browser.** Its script runs in the test suite under Node with a stand-in for the browser's document model. The look, the drag-and-drop zone and the print layout were not checked by eye in a browser. A page with one receipt is about 140 KB.

## Troubleshooting

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| A line that starts with `[FIRMSAFE-QUOTA]` | The pull requests in the window may need more requests than are left in the request budget or in the hourly quota. | Follow the advice in the line: raise `--max-api-requests`, shorten the window with `--days`, or run the scan when more of the hour's quota is left. |
| Exit code 4, message about quota | The response headers of the scan's requests reported fewer than 50 API requests left in the current hour, or fewer than your `--max-api-requests` value. | Wait until GitHub counts again, or use a token with more quota. |
| Exit code 4, message names the total time limit | One response did not fully arrive in time, in most cases within the 30 second limit. | Run the scan again later. The network to GitHub was slow for that one request. firmsafe never waits and retries on its own. |
| Exit code 4, request limit reached | The repository has more merged pull requests than the limit allows. | Raise `--max-api-requests`, shorten the window with `--days`, or use `--checkpoint-file PATH` to resume later. |
| Exit code 4, HTTP 401 or 403 | The token is missing, expired or lacks access. | Check `GITHUB_TOKEN`. For a private repository the token must be able to read it. |
| Exit code 4, HTTP 404 | The repository does not exist or the token cannot see it. | Check `--repo` and the token. |
| Exit code 4, HTTP 429 or a rate-limit header | GitHub or GitLab asked the scan to slow down, or `RateLimit-Remaining` is low. | Run the scan again later. firmsafe never waits and retries on its own. |
| Exit code 3 | The policy is missing or invalid. | Run `firmsafe init-policy`, or pass `--heuristic-critical-paths` to scan without one. With that flag, a missing or invalid policy falls back to the built-in signals and a notice is printed. |
| Exit code 3, message says the file already exists | `firmsafe init-policy` refuses to overwrite a `COGNITIVE.md`. | Edit the file you have, or pass `--force` to replace it. |
| Exit code 3, message mentions `GITHUB_REPOSITORY` | No repository was given. | Pass `--repo OWNER/REPO`. GitHub Actions sets `GITHUB_REPOSITORY` for the action. |
| Exit code 3, message mentions `--push-receipt` or `FIRMSAFE_LEDGER_TOKEN` | Receipt sync was requested without the required flag, token or endpoint. | Set `--push-receipt`, `--endpoint` (or `FIRMSAFE_LEDGER_URL`) and `FIRMSAFE_LEDGER_TOKEN`. |
| Exit code 4, message mentions `Ledger API` | The ledger endpoint returned an error, redirected to another host, or was unreachable. | Check the endpoint and token, or run again later. Nothing is retried or sent to another host. |
| Every module is suppressed | Too few contributors or too few large critical code path pull requests in the window. | Scan a longer window, for example `--days 180`, or check that the critical code path patterns match your directories. |
| Exit code 2 | The export failed verification. This indicates a bug. | Report it, with the rule name from the failure line. |
| Exit code 2, failure line names `RULE_FORBIDDEN_DIFF_OR_CODE` and a module path | A module path holds text the verifier treats as code, such as a semicolon or a brace that is not part of a route placeholder. | A folder may be named after code, for example `{}` or `{{name}}`. | List critical code paths in a `COGNITIVE.md` that do not include that folder. A scan with `--heuristic-critical-paths` cannot leave such a folder out. |
| Exit code 2, failure line names `RULE_FORBIDDEN_HANDLE` | A module path starts with `@`. This happens when a critical code path module is an npm scope folder or sits directly inside one at the repository root, for example `@acme/billing`. | When the scope folder is nested, name the folder below it in a `COGNITIVE.md` critical code path pattern, for example `packages/@acme/billing/invoices/**`. When the scope folder is at the repository root, no pattern avoids this, because every module under it starts with `@`. |

## Development

You need Python 3.11 or newer.

```bash
python -m pip install -e ".[dev]"
python -m pytest -v --cov=firmsafe
```

The tests run offline. A fixture blocks network access for the whole suite.

| Path | Contents |
| --- | --- |
| `src/firmsafe/` | The package: policy parsing, GitHub and GitLab clients, VCS provider layer and diff parser, checkpoint/resume, metrics, verifier, report, sync and command line. |
| `scripts/verify_export.py` | Standalone entry point for the verifier. |
| `schemas/firmsafe-summary.schema.json` | JSON Schema for schema 0.1.0 exports. |
| `schemas/firmsafe-summary-v0.2.schema.json` | JSON Schema for schema 0.2.0 exports. |
| `tests/` | Offline test suite. |
| `action.yml` | The composite GitHub Action. |
| `requirements-action.txt` | Hash-pinned PyYAML used by the action. |
| `AGENTS.md`, `SPEC.md` | Engineering contract and detailed specification. |

Before you change behavior, update this README and the specification.

## Roadmap

Planned for later versions:

- Imports of engineering-intelligence CSV exports from LinearB, DX and Swarmia.
- Enrichment with AI line-acceptance statistics from Git AI or Agent Trace.

## License

MIT. See [LICENSE](LICENSE).
