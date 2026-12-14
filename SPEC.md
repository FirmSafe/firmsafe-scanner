## 2. Scope Boundary, Exit-Code Contract & Repository Layout

### 2.1 v0.1 Scope vs. Deferred v0.2 Features

* **In Scope for v0.1:** `COGNITIVE.md` v0.1 parser + heuristic tier fallback, GitHub REST API scanner with a quota check that reads GitHub's response headers and a hard request budget, dual privacy/sample suppression (`k` contributors and `N` large PRs), rebase-resilient review-compression metrics, zero-dependency InfoSec export verifier (callable both via CLI and standalone script), JSON + Dual-SOC 2 Markdown reporter, hash-pinned Composite GitHub Action, and 100% offline pytest suite.
* **Explicitly Deferred to v0.2 (Do Not Implement in v0.1):** Offline LinearB/DX CSV ingestion (`ingest_csv.py`), `Git AI` / `Agent Trace` enrichment (`enrich_git_ai.py`), and GitLab REST ingestion.

### 2.2 Canonical CLI Exit-Code Table

Every CLI entrypoint (`firmsafe` and `scripts/verify_export.py`) must obey this exact exit-code table:

| Exit Code | Constant Name | Trigger Condition |
| --- | --- | --- |
| **`0`** | `EXIT_OK` | Command succeeded, export verification passed, and either `--fail-on-high-risk` was omitted or zero modules flagged `HIGH_REVIEW_COMPRESSION`. |
| **`1`** | `EXIT_HIGH_RISK` | Scan and export verification succeeded, `--fail-on-high-risk` was explicitly set, and at least 1 reported module has `risk_flag == "HIGH_REVIEW_COMPRESSION"`. |
| **`2`** | `EXIT_VERIFY_FAIL` | `verify_export` detected a schema violation, forbidden token, or suppression leak. Target JSON file is unlinked unless `--keep-on-fail` is set. |
| **`3`** | `EXIT_CONFIG_ERROR` | Invalid CLI flags, missing `COGNITIVE.md` (without `--heuristic-tiers`), YAML syntax/validation error, `min_distinct_contributors_k` under 3, `min_large_prs_n` under 3, or unreadable input path. |
| **`4`** | `EXIT_API_BUDGET` | The quota that GitHub's response headers report for the endpoints in use is below the minimum threshold before any file is fetched, `--max-api-requests` ceiling reached, or HTTP `401`/`403`/`404`/`429`/`5xx` returned (aborts immediately without sleeping). The only exception: a `404` from one of the no-setup discovery endpoints of 4.6 Step 0b (`--heuristic-tiers` only) means the file or rule does not exist and the scan continues. |

### 2.3 Exact v0.1 File Tree

```text
firmsafe/
├── AGENTS.md
├── SPEC.md
├── LICENSE                          # MIT License text
├── README.md                        # SHA-pinning guide, metric definitions, InfoSec & GDPR notes
├── COGNITIVE.md                     # Dogfooded v0.1 policy for firmsafe itself
├── action.yml                       # Composite GitHub Action using hash-pinned PyYAML
├── pyproject.toml                   # PEP 639 metadata; Python >=3.11; sole runtime dep: PyYAML
├── requirements-action.txt          # Hash-pinned PyYAML==6.0.2 binary wheels for action.yml
├── schemas/
│   └── firmsafe-summary.schema.json # Strict JSON Schema (Draft 2020-12, additionalProperties: false)
├── scripts/
│   └── verify_export.py             # 9-line zero-dependency stdlib launcher for InfoSec audits
├── src/
│   └── firmsafe/
│       ├── __init__.py              # 100% stdlib-only (__version__ via importlib.metadata)
│       ├── __main__.py              # Enables python -m firmsafe
│       ├── models.py                # Frozen dataclasses & canonical exit-code constants
│       ├── policy.py                # COGNITIVE.md parser, glob decision table, prefix bucketer
│       ├── privacy.py               # Volatile per-run HMAC-SHA256 pseudonymizer & bot detector
│       ├── ingest_github.py         # Stdlib urllib client, quota from response headers, early warning for long scans, immediate patch drop
│       ├── metrics.py               # Dual suppression (k>=3 & N>=3), rebase-safe latency & KPIs
│       ├── verify_export.py         # 100% stdlib-only verifier (non-echoing errors + SHA-256 receipt)
│       ├── report.py                # JSON writer & Markdown table escaper + Dual SOC 2 crosswalk
│       └── cli.py                   # argparse entrypoint: init-policy, scan, verify-export
└── tests/
    ├── conftest.py                  # Autouse socket-blocking fixture + synthetic PR builders
    ├── test_policy.py               # Glob decision table, prefix normalization, threshold floors
    ├── test_metrics.py              # Dual suppression, rebase vs rubber-stamp, pair trailers
    ├── test_ingest_github.py        # Quota abort, request budget cap, long-scan warning, 429 abort, patch scrub
    └── test_verify_and_cli.py       # AST stdlib check, schema parity, non-echoing errors, CLI codes

```

## 4. Module-by-Module Engineering Specification (`SPEC.md`)

### 4.1 Packaging (`pyproject.toml` & `requirements-action.txt`)

```toml
[build-system]
requires = ["setuptools>=77.0"]
build-backend = "setuptools.build_meta"

[project]
name = "firmsafe"
version = "0.1.0"
description = "Zero-code-retention Tier-2 PR review-depth governance CLI"
readme = "README.md"
license = "MIT"
license-files = ["LICENSE"]
requires-python = ">=3.11"
dependencies = [
  "PyYAML>=6.0.2,<7.0",
]

[project.optional-dependencies]
dev = [
  "pytest>=8.2.0",
  "pytest-cov>=5.0.0",
]

[project.scripts]
firmsafe = "firmsafe.cli:main"

[tool.setuptools.packages.find]
where = ["src"]

[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-q --strict-markers"

```

* **`requirements-action.txt`:** Pin `PyYAML==6.0.2` with real `--hash=sha256:...` digests covering Python 3.11/3.12 `manylinux` (`x86_64` and `aarch64`), `macos`, and source tarball distributions retrieved from PyPI JSON metadata (`https://pypi.org/pypi/PyYAML/6.0.2/json`, or generated via `pip hash` during Milestone 3 packaging) so `pip install --require-hashes --only-binary=:all:` succeeds deterministically inside `ubuntu-latest` GitHub runners.

---

### 4.2 `src/firmsafe/__init__.py` & `src/firmsafe/__main__.py`

* **`src/firmsafe/__init__.py` (Stdlib Only):**
```python
from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("firmsafe")
except PackageNotFoundError:
    __version__ = "0.1.0"

__all__ = ["__version__"]

```


* **`src/firmsafe/__main__.py`:**
```python
from firmsafe.cli import main

if __name__ == "__main__":
    raise SystemExit(main())

```



---

### 4.3 Domain Models & Exceptions (`src/firmsafe/models.py`)

Define canonical exit codes (`EXIT_OK = 0`, `EXIT_HIGH_RISK = 1`, `EXIT_VERIFY_FAIL = 2`, `EXIT_CONFIG_ERROR = 3`, `EXIT_API_BUDGET = 4`), typed exceptions (`FirmSafeError`, `PolicyConfigError` → exit `3`, `ApiBudgetError` → exit `4`, `ExportVerificationError` → exit `2`), and `@dataclass(frozen=True, slots=True)` structures:

* `PrivacyConfig`: `min_distinct_contributors_k: int = 3`, `min_large_prs_n: int = 3`, `contributor_window_days: int = 180`. In `__post_init__`, raise `PolicyConfigError` if `min_distinct_contributors_k < 3`, `min_large_prs_n < 3`, or `contributor_window_days < 90`.
* `ThresholdsConfig`: `large_pr_net_loc: int = 200`, `fast_approval_minutes: float = 3.0` (raise `PolicyConfigError` if `large_pr_net_loc < 1` or `fast_approval_minutes <= 0`).
* `ExclusionsConfig`: `bot_authors: tuple[str, ...]`, `generated_and_lockfiles: tuple[str, ...]`.
* `TierRule`: `raw_pattern: str`, `static_prefix: str | None`, `regex: re.Pattern[str]`, `basis: str = "COGNITIVE_MD"` (one of `"COGNITIVE_MD"`, `"CODEOWNERS"`, `"BRANCH_RULE"`, "FILE_TREE", `"KEYWORD"`; an explicit policy may only use `"COGNITIVE_MD"` rules), `ignore_case: bool = False` (must be a real `bool` and must agree with the compiled `regex`: `True` only when the pattern was compiled with `re.IGNORECASE`; `ValueError` otherwise).
* `CognitivePolicy`: `spec_version: str`, `policy_owner: str`, `window_days: int`, `policy_mode: Literal["explicit", "heuristic"]`, `privacy: PrivacyConfig`, `thresholds: ThresholdsConfig`, `tier_2_rules: tuple[TierRule, ...]`, `exclusions: ExclusionsConfig`.
* `FileStat`: `filename: str`, `additions: int`, `deletions: int`, `status: str`.
* `ReviewEvent`: `reviewer_token: str`, `state: str`, `submitted_at: datetime`, `is_substantive_body: bool`, `is_bot: bool`.
* `CommentEvent`: `author_token: str`, `created_at: datetime`, `is_bot: bool`. Used for an inline review comment and for a comment in the pull request conversation alike; the comment text is never kept.
* `CommitEvent`: `authored_at: datetime`, `committed_at: datetime`, `is_merge_commit: bool`, `has_human_coauthor_trailer: bool`.
* `PullRequestRecord`: `created_at: datetime`, `merged_at: datetime`, `author_token: str`, `is_bot_author: bool`, `labels: tuple[str, ...]`, `files: tuple[FileStat, ...]`, `reviews: tuple[ReviewEvent, ...]`, `inline_comments: tuple[CommentEvent, ...]` (inline review comments), `commits: tuple[CommitEvent, ...]`, `conversation_comments: tuple[CommentEvent, ...]` (comments in the pull request conversation). Neither comment field has a default; every record states both.
* `ModuleReport`:
* `module_path: str`
* `status: Literal["REPORTED", "SUPPRESSED_K_ANONYMITY", "SUPPRESSED_LOW_SAMPLE"]`
* `large_tier2_pr_count: int | None = None`
* `folded_duplicate_pr_count: int | None = None` (required and at least `0` on a reported module; absent on a suppressed module)
* `zero_comment_approval_rate: float | None = None`
* `fast_uncommented_approval_rate: float | None = None`
* `median_last_push_to_approval_min: float | None = None`
* `post_first_review_commit_ratio: float | None = None`
* `risk_flag: Literal["HIGH_REVIEW_COMPRESSION", "MODERATE_REVIEW_COMPRESSION", "HEALTHY_OVERSIGHT"] | None = None`
 * `basis: str | None = None` (required in practice: one of `"COGNITIVE_MD"`, `"CODEOWNERS"`, "BRANCH_RULE", `"FILE_TREE"`, `"KEYWORD"`, naming the signal that found the module; present on reported and suppressed modules alike)



---

### 4.4 Policy Parser, Glob Decision Table & Canonical `module_path` (`src/firmsafe/policy.py`)

#### A. Path Normalization

`normalize_posix_path(raw: str) -> str`: Reject `\r` or `\n` (`PolicyConfigError`). Replace `\` with `/`, collapse repeated `/` into single `/`, strip leading `./`, and strip leading and trailing `/`. Empty result raises `PolicyConfigError`.

#### B. Formal Glob-to-Regex Decision Table (`compile_glob(pattern: str) -> re.Pattern[str]`)

Normalize `pattern`, split on `/` into segments, and collapse consecutive `"**"` segments into a single `"**"`. If any segment contains `"**"` alongside other characters (e.g., `foo**bar`), raise `PolicyConfigError`. Translate segments strictly per this table:

| Pattern Shape | Segment Condition | Emitted Regex Fragment | Must Match | Must NOT Match |
| --- | --- | --- | --- | --- |
| **Universal** | `segments == ["**"]` | `^.+$` | `a.py`, `a/b/c.py` | *(empty string)* |
| Leading `**` | `i == 0` and `seg == "**"` (with more segments after) | `(?:.+/)?` *(prepended to segment `1` without extra `/`)* | `**/auth.py` → `auth.py`, `src/v1/auth.py` | `my_auth.py` *(unless `*auth.py`)* |
| Middle `**` | `0 < i < len - 1` and `seg == "**"` | Joins left fragment and right fragment with `(?:/|/.+/)` *(0 or more dirs)* | `db/**/migration.sql` → `db/migration.sql` AND `db/v1/2/migration.sql` | `db_v2/migration.sql` |
| Trailing `**` | `i == len - 1` and `seg == "**"` (with segments before) | `/.+` *(appended to segment `len - 2`)* | `services/billing/**` → `services/billing/a.py`, `services/billing/x/y.py` | `services/billing` *(file)*, `services/billing2/a.py` |
| **Single-segment wildcards** | Segment without `**` | Char-by-char: `*` → `[^/]*`, `?` → `[^/]`, other `c` → `re.escape(c)`; adjacent regular segments join with `/` | `services/*.py` → `services/app.py` | `services/sub/app.py` |

Wrap final expression in `re.compile(f"^{expr}$")`.

#### C. Canonical `module_path` Derivation (Normalized Directory Prefix)

`module_path` is **always** a normalized POSIX directory prefix (never a glob pattern):

1. **Explicit `COGNITIVE.md` mode (`policy_mode == "explicit"`):**
* When compiling each pattern in `tiers.tier_2_critical.paths`, compute `static_prefix`: take all leading segments of the normalized pattern that contain neither `*` nor `?`.
* If `len(static_prefix_segments) >= 1` (e.g., `"services/billing/**"` → `"services/billing"`, `"db/**/migration.sql"` → `"db"`), `module_path` is `"/" .join(static_prefix_segments)`. Only directory segments count toward `static_prefix`; a trailing file-name segment never becomes a `module_path`. A pattern that names one file therefore gives the directory that contains it (`"src/firmsafe/verify_export.py"` → `"src/firmsafe"`), and a pattern with no plain directory segment before it (e.g., `"action.yml"` or `"**/*.sql"`) follows the matched-file rule, so a root file gives `"_root"`.
* If segment `0` already contains a wildcard (e.g., `"**/migrations/**"` or `"*.sql"`), derive `module_path` from the **matched file's directory**:
* For `"**/migrations/**"` matching `"apps/core/migrations/001.sql"`: take the directory prefix up to and including the segment matching the last non-`**` pattern directory (`"apps/core/migrations"`).
* If the matched file sits at repository root (`"schema.sql"` with no parent folder), `module_path` is `"_root"`.
* When the same pattern directory appears more than once in a path (for example `"**/migrations/**"` matching `"migrations/foo/migrations/001.sql"`), a declared pattern takes the last place where its last run of plain directory segments matches (`"migrations/foo/migrations"`), and a keyword pattern takes the first folder whose name contains the keyword, as item 2 below says.




2. **Heuristic fallback mode (`policy_mode == "heuristic"` via `--heuristic-tiers`):**
* Default directory patterns: `("**/*auth*/**", "**/*billing*/**", "**/*payment*/**", "**/*ledger*/**", "**/*migration*/**", "**/*crypto*/**", "**/*security*/**", "**/*infra*/**", "**/*terraform*/**")`.
* When a file matches `**/*<kw>*/**`, split the matched file's parent directory segments and take the prefix through the **first** directory segment matching `*<kw>*` (e.g., `"services/billing/stripe/charge.py"` → `"services/billing"`; `"auth/jwt.py"` → `"auth"`).
* **Letter case of the folder keywords:** the built-in keyword patterns are compiled with `re.IGNORECASE | re.ASCII` (`compile_glob(pattern, ignore_case=True)` through `make_tier_rule(pattern, basis="KEYWORD", ignore_case=True)` in `heuristic_policy()`), so a folder is found whatever the letter case of its name: `src/Shop/Component/Payment/Controller/Capture.php` gives `src/Shop/Component/Payment`. Only ASCII letters change case; a letter that merely looks like an ASCII one does not match. The directory segments are taken from the path as the repository spells it, so `module_path` keeps that spelling and is never lower-cased. Every other pattern (from `COGNITIVE.md`, a `CODEOWNERS` file or a branch rule) matches as it is written.


3. **No-Setup Discovery (`policy_mode == "heuristic"` only; data from SPEC 4.6 Step 0b).** Three bases add Tier-2 rules ahead of the folder keywords, in this order of confidence:
* **Declared, `basis: "CODEOWNERS"` or `"BRANCH_RULE"`:** every path pattern in a `CODEOWNERS` file (`CODEOWNERS`, `docs/CODEOWNERS`, `.github/CODEOWNERS`) and every `restricted_file_paths` entry of a `file_path_restriction` branch rule becomes a Tier-2 pattern. A trailing `/` means the whole directory (`docs/` → `docs/**`). The bare `*` pattern is dropped because it names a default owner or a blanket restriction, not one path. A declared path that matches one fifth or more of the files in the file tree is dropped as well: that is an ownership default (such as `packages/` in a monorepo), not one critical path. At most 500 declared paths are used in total, in the order declared (`CODEOWNERS` files first, then branch rules). Both rules need a complete file tree. Without one (no tree, a truncated tree, or a tree over the limits below), no declared path and no structural rule is used. Measuring is bounded to 5 million file comparisons; a path that could not be measured within that budget is dropped. Owners named in `CODEOWNERS` are used for nothing and never kept. A line needs a path and an owner: a line holding only owners, or whose first token is a team handle (`@name` or `@org/team`) or an email address, names no path. A first token that starts with `@` is a path only when it ends with `/`, and a path with `@` inside it, such as an npm scope folder (`packages/@acme/core/`), is a path.
* **Structural, `basis: "FILE_TREE"`:** from the file tree's paths only (never file contents), in two kinds.
  *Whole folders* become the pattern `<directory>/**`: `.github/workflows/` when it contains a file; the folder holding a `kustomization.yml`/`.yaml`, a `Chart.yml`/`.yaml` or `Chart.lock`, or any YAML/JSON, Terraform or container file inside a `k8s`, `kubernetes`, `kube`, `helm` or `charts` folder (Kubernetes and Helm folders); and every folder holding at least two versioned migration files (`V1__name.sql`, `0001_name.py`, `20261001000000_name.rb`, `up.sql`/`down.sql`).
  *Single files* become a pattern for that one file, so the file belongs to the module of the folder that contains it without making the rest of that folder Tier 2: a file named `Dockerfile`, `Dockerfile.<variant>` or `<name>.Dockerfile`, a `docker-compose*.yml`/`.yaml` or `compose*.yml`/`.yaml`, a `*.tf` or `*.tf.json`, or a `*.k8s.*`, `*.kubernetes.*` or `*.minikube.*` YAML/JSON file outside a Kubernetes or Helm folder. A file in the repository root belongs to the module `_root`. The repository root is never a whole-folder rule, because that would make every file Tier 2. At most 128 folders and 512 single files are used, shallowest or alphabetically first. A list that exceeds the response limits (more than 2,000 branch-rule paths or 2,000 CODEOWNERS lines, a path over 400 characters in a declaration, more than 100,000 tree entries or a tree path over 1,024 characters) is treated as absent, as is the whole CODEOWNERS file or tree it came from.
* **Keyword fallback, `basis: "KEYWORD"`:** the patterns of item 2 above.
* Rules are tried declared, then structural, then keyword; the deepest structural directory is tried before a shallower one. The first matching rule decides the module. When rules of several bases feed one module, its `basis` is the best-founded one.

4. **Exclusion Precedence:** Always evaluate `exclusions.generated_and_lockfiles` **before** Tier-2 matching. Default exclusions in heuristic mode (and merged when omitted): `("**/package-lock.json", "**/pnpm-lock.yaml", "**/yarn.lock", "**/poetry.lock", "**/uv.lock", "**/Cargo.lock", "**/go.sum", "**/*.pb.go", "**/*.generated.*", "**/*.min.js", "**/snapshots/**")`.

---

### 4.5 Volatile Pseudonymizer (`src/firmsafe/privacy.py`)

* `EphemeralPseudonymizer`: Generates `self._key = os.urandom(32)` in `__init__`. Method `token(raw: str) -> str` returns `hmac.new(self._key, raw.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()`. Never write tokens or `_key` to disk or logs.
* `is_bot_account(login: str, user_type: str | None, configured_bots: tuple[str, ...]) -> bool`: Returns `True` when `(user_type or "").lower() == "bot"`, `login.strip().lower().endswith("[bot]")`, or `login.strip().lower()` is in `{b.lower() for b in configured_bots}`.

---

### 4.6 GitHub REST Scanner & Hard Request Budget (`src/firmsafe/ingest_github.py`)

1. **Client State & Budget Enforcement:**
* Constructor receives `base_url: str` (default `os.environ.get("GITHUB_API_URL", "https://api.github.com")`), `token: str | None` (`os.environ.get("GITHUB_TOKEN")`), `max_api_requests: int = 800`, and `timeout_sec: float = 15.0`.
* **Total time limit per request:** The constructor also takes `total_timeout_sec: float = 30.0`. `timeout_sec` stays the socket timeout of `urllib`, which starts again whenever a few bytes arrive. `timeout_sec` and `total_timeout_sec` must both be finite numbers above 0; `NaN` and infinity are rejected with `PolicyConfigError` (exit `3`). Each request gets a total time limit of `total_timeout_sec`, counted from the start of the request. The limit is strict while the body is read: the body is read in chunks with `read1`, the limit is checked before and after every chunk, and the socket wait is shortened to the time left. Before the body arrives, the socket timeout passed to `urllib` is `min(timeout_sec, total_timeout_sec)`, so no single wait lasts longer than the total limit, and the total limit is checked as soon as the headers have arrived. A connection or header phase that keeps making slow progress can therefore run past the limit. Fallback: when the socket cannot be reached through the response's file object, the limit is checked only between chunks, and one wait of up to `timeout_sec` can run past the limit. When the limit passes, raise `ApiBudgetError("GitHub API response did not arrive within the total time limit")`: exit code `4`, fixed text, no sleep and no retry. Before the body arrives, any other failure, including a timeout of the plain socket timeout, raises `ApiBudgetError("GitHub API could not be reached")` with the same exit code. A `urllib.error.URLError`, `OSError` or `http.client.HTTPException` while the body is read raises `ApiBudgetError("GitHub API could not be read")`.
* Maintain `self.requests_used: int = 0`.
* **Step 0 Quota check (`check_rate_limit()`):** No request of its own is made; `GET /rate_limit` is never called. GitHub documents the `x-ratelimit-*` response headers as the authoritative quota numbers and states that they can differ from `GET /rate_limit`, so the quota is read from the headers of the scan's own responses (`_read_rate_limit(headers)`: `x-ratelimit-limit`, `x-ratelimit-remaining`, `x-ratelimit-reset`, each used only when it is a plain decimal number of at most 15 digits; otherwise the numbers of the previous response stand; nothing else from a header is kept; `GitHubClient.rate_limit: RateLimit | None`). `check_rate_limit()` makes no request: it raises `ApiBudgetError(f"Insufficient GitHub API quota remaining ({remaining} < {min_required}).")` when `rate_limit.remaining < min_required = min(50, max_api_requests)`. It is called after every page of the pull request listing, so it runs before any file, review, comment or commit is fetched. Without quota headers (an API that sends none) it does nothing, and the scan still stops at the first request the API refuses.
* Before every subsequent HTTP request, check `if self.requests_used >= self.max_api_requests: raise ApiBudgetError(...)`, then increment `self.requests_used += 1`.
* **Zero-Sleep Failure Policy:** On HTTP `401`, `403`, `404`, `429`, or `5xx`, or `urllib.error.URLError`, **do not sleep**—immediately raise `ApiBudgetError` with HTTP status code (never echoing the `Authorization` header).


* **Step 0b No-Setup Discovery (`discover()`, heuristic mode only):** Before the pull request list, all through the same budgeted request path:
* `GET /repos/{owner}/{repo}` → `default_branch` only.
* `GET /repos/{owner}/{repo}/rules/branches/{default_branch}?per_page=100` → `type` and `parameters.restricted_file_paths` of `file_path_restriction` rules.
* `GET /repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1` → `path` and `type` of each entry, and `truncated`. A truncated tree is treated as no tree.
* `GET /repos/{owner}/{repo}/contents/{CODEOWNERS | docs/CODEOWNERS | .github/CODEOWNERS}` → the base64 `content` of the file (up to 256 KiB). With a complete tree, only the locations the tree lists are requested.
* A `404` on any of these endpoints means the file or rule does not exist: the scan continues without that signal. Any other status, and a `404` on any other endpoint, still aborts with exit `4` without sleeping. Up to six requests are added, and each counts against `max_api_requests`.

2. **Two-Window Scan Loop & Immediate Memory Scrub:**
* `metrics_cutoff = now_utc - timedelta(days=policy.window_days)` (default 90 days).
* `privacy_cutoff = now_utc - timedelta(days=max(policy.privacy.contributor_window_days, policy.window_days))` (default 180 days).
* Paginate `GET /repos/{owner}/{repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100` via `Link: <...>; rel="next"`. Stop paging as soon as a PR has `updated_at < privacy_cutoff`.
* **The window is listed first (`_list_window()`):** The whole window is listed before any file, review, comment or commit is fetched, so the size of the scan is known early at one request per 100 closed PRs. For every merged PR of the window written by a person, keep only `_ListedPullRequest` (`number`, `created_at`, `merged_at`, `author_token`, `labels`, `in_metrics_window`) in volatile memory; the login string is replaced by its pseudonymous token as the listing is read and is not kept. A PR whose author is a bot, or an account GitHub does not name, is skipped here and counted in `bots_and_excluded_prs_skipped` when `merged_at >= metrics_cutoff`.
* Skip unmerged PRs (`merged_at is None`) or PRs with `merged_at < privacy_cutoff`.
* If `is_bot_account` is `True` for `pr["user"]`, increment `bots_and_excluded_prs_skipped` (when `merged_at >= metrics_cutoff`) and continue without calling `/files`.
* Fetch `/repos/{owner}/{repo}/pulls/{number}/files?per_page=100` (following `Link` pagination if a PR touches over 100 files):
* **Immediate Scrub:** On every dictionary `item` in the parsed response list, immediately execute:
```python
item.pop("patch", None)
item.pop("raw_url", None)
item.pop("blob_url", None)
item.pop("contents_url", None)

```


* Filter files through `policy.exclusions.generated_and_lockfiles`. If **zero** non-excluded files remain on the PR, increment `bots_and_excluded_prs_skipped` (when `merged_at >= metrics_cutoff`) and continue.
* Classify remaining files against `policy.tier_2_rules`.
* **Fast Skip:** If zero files match Tier-2, count the PR in `total_merged_prs_analyzed` (when `merged_at >= metrics_cutoff`) and **skip** `/reviews`, `/comments`, and `/commits`.
* If at least 1 file matches Tier-2:
* Fetch `/pulls/{number}/reviews?per_page=100`, `/pulls/{number}/comments?per_page=100` (inline review comments) and `/repos/{owner}/{repo}/issues/{number}/comments?per_page=100` (the comments in the pull request conversation; each reduced to author token, `created_at` and the bot flag, its text never read) (needed across the full 180-day window for `k` contributor counting). The two comment lists are kept apart in the record (`inline_comments`, `conversation_comments`) and count the same in every metric.
* Fetch `/pulls/{number}/commits?per_page=100` **only** when `merged_at >= metrics_cutoff` (saves API calls on days 91–180).
* **Early warning for a long scan (`long_scan_warning(pull_requests, requests_used, max_api_requests, rate_limit)`):** Once the window is listed and before any file is fetched, let `n` be the number of listed merged PRs. The scan needs at least `n` further requests (the files of every PR) and at most `n * 5` (files, reviews, inline comments, conversation comments and commits for every PR), apart from extra pages. Two limits can stop the scan: `budget_left = max_api_requests - requests_used` and `rate_limit.remaining`. When `n * 5` passes neither limit, nothing is reported. Otherwise a warning is handed to the `warn` callback of `scan()` (the CLI prints it to stderr as `[FIRMSAFE-QUOTA] ...`); the callback is optional, its absence changes nothing else, and an exception raised by the callback is ignored so that it cannot stop the scan. The warning states the number of merged PRs in the window, whether the scan cannot finish (the lower number passes a limit) or may not finish (only the upper number does), the requests needed, what is left of each limit that the upper number passes, that the scan stops with exit code `4` at the first limit reached, and what to do: raise `--max-api-requests` or shorten the window when the budget is passed; run the scan when more of the hour's quota is left, or shorten the window, when the upper number fits in a full hour (`n * 5 <= rate_limit.limit`); otherwise shorten the window. The reset time is printed only as `HH:MM UTC`, and not at all when it is outside what a date can hold. No header value is ever printed as it arrived. The warning never stops the scan.







---

### 4.7 Dual Suppression & Rebase-Safe Metric Math (`src/firmsafe/metrics.py`)

1. **Helper Filters:**
* `is_substantive_body(body: str | None) -> bool`: Strip whitespace; return `False` if length is under 25 characters or lowercase alphanumeric words stripped of punctuation match `{"lgtm", "looks good to me", "looks good", "approved", "ship it", "good to merge"}`; else `True`.
* `has_human_coauthor_trailer(commit_message: str) -> bool`: Scan lines matching `(?i)^\s*co-authored-by:\s*(.+)$`. Ignore any line containing `"claude"`, `"anthropic"`, `"copilot"`, `"cursor"`, `"openai"`, `"chatgpt"`, `"gemini"`, `"codeium"`, `"windsurf"`, `"aider"`, `"devin"`, or `"[bot]"`. Return `True` if at least one human co-author trailer remains.
* `is_human_paired(pr: PullRequestRecord) -> bool`: `True` if lowercase `pr.labels` intersects `{"paired", "pair-programmed", "mob", "mob-programmed"}` OR any commit in `pr.commits` has `has_human_coauthor_trailer == True`.


2. **Dual Suppression Rules (Applied Per Discovered Tier-2 `module_path`):**
* **Rule 1 (`k`-Anonymity over `privacy_cutoff` 180-day window):** Collect distinct human pseudonym tokens across all non-bot PRs touching `module_path` (`pr.author_token`, non-bot `r.reviewer_token`, non-bot `c.author_token` for every comment in `p.inline_comments` and `p.conversation_comments`). If `len(distinct_tokens) < policy.privacy.min_distinct_contributors_k`, emit:
`ModuleReport(module_path=mod, status="SUPPRESSED_K_ANONYMITY")` (all numeric fields `None`).
* **Rule 2 (Minimum Sample `N` over `metrics_cutoff` 90-day window):** Among non-bot PRs with `merged_at >= metrics_cutoff`, compute module-specific `mod_loc = sum(f.additions + f.deletions for f in pr_mod_files)` and `mod_additions = sum(f.additions for f in pr_mod_files)` / `mod_deletions = sum(f.deletions for f in pr_mod_files)`. A PR qualifies as large only when `mod_loc >= policy.thresholds.large_pr_net_loc` (default `200`) and `mod_additions * 100 > mod_deletions`; deletion-dominated changes add at most one line per 100 deleted lines and do not qualify. Fold qualifying copies of one change as defined below. Let `N` be the number of distinct changes. If `N < policy.privacy.min_large_prs_n` (default `3`), emit:
`ModuleReport(module_path=mod, status="SUPPRESSED_LOW_SAMPLE")` (all numeric fields `None`—never leak `N=1` or `N=2` counts, folded-copy counts or rates).

  **Copy-folding rule (no new API requests):** Compare only each PR's already-scrubbed, non-excluded `FileStat` records. Two qualifying PRs are copies when either:
  1. their complete ordered multisets of `(filename, additions, deletions, status)` are identical, regardless of author; or
  2. they have the same `author_token` and one PR's complete set of changed filenames contains the other's (equal sets and proper subsets both qualify).

  Join every PR connected by these comparisons into one change. Keep the PR with the earliest `created_at` (then earliest `merged_at`, then the canonical file-statistics signature) as its representative, and use only that PR's review, comment and commit metadata in every metric. `folded_duplicate_pr_count` is the number of other qualifying PRs in the group. The rule catches identical patches carried by different people and same-author ports that gain branch-only files or line-count differences. Different authors with the same paths but different statistics remain separate samples.


3. **Rebase-Safe Timestamp Proxy & Core Metrics (Only When `k >= min_k` AND `N >= min_n`):**
* *Timestamp Proxy Contract:* GitHub's REST `/commits` endpoint provides git `author.date` (`authored_at`) and `committer.date` (`committed_at`), not server push timestamps. Clicking *"Update branch (rebase)"* rewrites `committed_at` to the rebase instant while preserving `authored_at`, whereas authoring commits locally days before opening a PR makes `authored_at` precede `pr.created_at`. Therefore, for each non-merge commit `c`, define its review-availability timestamp as `effective_ready_at(c, pr) = max(c.authored_at, pr.created_at)`.
* For each qualifying large PR `p` that remains after deletion filtering and copy folding (`N >= 3` distinct changes):
* `paired = is_human_paired(p)`
* `substantive_feedback_times`: timestamps of all non-bot, non-author comments in `p.inline_comments` and in `p.conversation_comments` (`c.created_at`), plus non-bot, non-author `p.reviews` (`r.submitted_at`) where `r.state in {"CHANGES_REQUESTED", "COMMENTED"}` or `r.is_substantive_body`. A comment in the conversation counts exactly like an inline review comment, whatever its length; its text is never read.
* `substantive_count = len(substantive_feedback_times)`
* `approvals = [r for r in p.reviews if not r.is_bot and r.reviewer_token != p.author_token and r.state == "APPROVED" and r.submitted_at <= p.merged_at]`
* **`is_zero_comment`:** `bool(approvals) and substantive_count == 0 and not paired`.
* **`latency_min`:** If `approvals` is non-empty, let `t_approval = max(r.submitted_at for r in approvals)`. Filter `prior_commits = [c for c in p.commits if not c.is_merge_commit and c.committed_at <= t_approval + timedelta(minutes=1)]`. If non-empty, `last_ready = max(max(c.authored_at, p.created_at) for c in prior_commits)` and `latency_min = max(0.0, (t_approval - last_ready).total_seconds() / 60.0)`; else `None`.
* **`is_fast_uncommented`:** `latency_min is not None and latency_min < policy.thresholds.fast_approval_minutes and substantive_count == 0 and not paired`.
* **`has_post_review_commit`:** If `substantive_feedback_times` is empty, `False`. Else let `t_first_feedback = min(substantive_feedback_times)` and return `any(not c.is_merge_commit and c.authored_at > t_first_feedback for c in p.commits)` (requiring `authored_at > t_first_feedback` prevents pure branch-update rebases from masquerading as review rework).


* Aggregate across `N`:
* `large_tier2_pr_count = N` (distinct changes after deletion filtering and copy folding); `folded_duplicate_pr_count = number of qualifying PRs removed by copy folding`.
* `zero_comment_approval_rate = round(zero_comment_count / N, 3)`
* `fast_uncommented_approval_rate = round(fast_uncommented_count / N, 3)`
* `median_last_push_to_approval_min = round(float(statistics.median(latencies)), 1) if latencies else None`
* `post_first_review_commit_ratio = round(post_review_commit_count / N, 3)`


* **Risk Flag (`risk_flag`):**
* If `zero_comment_approval_rate >= 0.35` or `fast_uncommented_approval_rate >= 0.20` or `post_first_review_commit_ratio < 0.15`: `"HIGH_REVIEW_COMPRESSION"`
* Else if `zero_comment_approval_rate >= 0.20` or `post_first_review_commit_ratio < 0.30`: `"MODERATE_REVIEW_COMPRESSION"`
* Else: `"HEALTHY_OVERSIGHT"`





---

### 4.8 Canonical JSON Schema & Zero-Dependency Verifier (`schemas/firmsafe-summary.schema.json`, `src/firmsafe/verify_export.py`, `scripts/verify_export.py`)

#### A. `schemas/firmsafe-summary.schema.json`

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "FirmSafeSummaryExport",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "schema_version",
    "generated_at_utc",
    "window_days",
    "policy_mode",
    "privacy_policy",
    "repo_overview",
    "tier_2_modules"
  ],
  "properties": {
    "schema_version": { "const": "0.1.0" },
    "generated_at_utc": {
      "type": "string",
      "pattern": "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$"
    },
    "window_days": { "type": "integer", "minimum": 1, "maximum": 366 },
    "policy_mode": { "enum": ["explicit", "heuristic"] },
    "privacy_policy": {
      "type": "object",
      "additionalProperties": false,
      "required": ["min_contributors_k", "min_large_prs_n", "contributor_window_days"],
      "properties": {
        "min_contributors_k": { "type": "integer", "minimum": 3 },
        "min_large_prs_n": { "type": "integer", "minimum": 3 },
        "contributor_window_days": { "type": "integer", "minimum": 90 }
      }
    },
    "repo_overview": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "total_merged_prs_analyzed",
        "bots_and_excluded_prs_skipped",
        "tier_2_merged_prs",
        "tier_2_pr_share_pct"
      ],
      "properties": {
        "total_merged_prs_analyzed": { "type": "integer", "minimum": 0 },
        "bots_and_excluded_prs_skipped": { "type": "integer", "minimum": 0 },
        "tier_2_merged_prs": { "type": "integer", "minimum": 0 },
        "tier_2_pr_share_pct": { "type": "number", "minimum": 0.0, "maximum": 100.0 }
      }
    },
    "tier_2_modules": {
      "type": "array",
      "items": {
        "oneOf": [
          {
            "type": "object",
            "additionalProperties": false,
            "required": ["module_path", "status", "basis"],
            "properties": {
              "module_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "pattern": "^(?!/)(?!.*/$)(?!.*//)(?!.*[*?\\r\\n]).+$"
              },
              "basis": {
                              "enum": ["COGNITIVE_MD", "CODEOWNERS", "BRANCH_RULE", "FILE_TREE", "KEYWORD"]
                            },
              "status": {
                "enum": ["SUPPRESSED_K_ANONYMITY", "SUPPRESSED_LOW_SAMPLE"]
              }
            }
          },
          {
            "type": "object",
            "additionalProperties": false,
            "required": [
              "module_path",
              "status",
              "basis",
              "large_tier2_pr_count",
              "folded_duplicate_pr_count",
              "zero_comment_approval_rate",
              "fast_uncommented_approval_rate",
              "median_last_push_to_approval_min",
              "post_first_review_commit_ratio",
              "risk_flag"
            ],
            "properties": {
              "module_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "pattern": "^(?!/)(?!.*/$)(?!.*//)(?!.*[*?\\r\\n]).+$"
              },
              "basis": {
                              "enum": ["COGNITIVE_MD", "CODEOWNERS", "BRANCH_RULE", "FILE_TREE", "KEYWORD"]
                            },
              "status": { "const": "REPORTED" },
              "large_tier2_pr_count": { "type": "integer", "minimum": 3 },
              "folded_duplicate_pr_count": { "type": "integer", "minimum": 0 },
              "zero_comment_approval_rate": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
              "fast_uncommented_approval_rate": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
              "median_last_push_to_approval_min": {
                "type": ["number", "null"],
                "minimum": 0.0
              },
              "post_first_review_commit_ratio": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
              "risk_flag": {
                "enum": [
                  "HIGH_REVIEW_COMPRESSION",
                  "MODERATE_REVIEW_COMPRESSION",
                  "HEALTHY_OVERSIGHT"
                ]
              }
            }
          }
        ]
      }
    }
  }
}

```

The summary's `generated_at_utc` is the UTC time at which the summary is built after the scan, not the scan's start time. The contributor-window length remains anchored to `ScanResult.scanned_at`, together with the metric and privacy cutoffs.

#### B. `src/firmsafe/verify_export.py` (100% Stdlib Only)

* Export explicit module-level `frozenset` constants (`ROOT_KEYS`, `PRIVACY_POLICY_KEYS`, `REPO_OVERVIEW_KEYS`, `SUPPRESSED_MODULE_KEYS`, `REPORTED_MODULE_KEYS`, `MODULE_BASES`) so `test_verify_and_cli.py` can assert exact parity against `schemas/firmsafe-summary.schema.json`.
* Validate every type, numeric floor (`min_contributors_k >= 3`, `min_large_prs_n >= 3`, `large_tier2_pr_count >= 3`, `folded_duplicate_pr_count >= 0`, boolean checks rejecting `isinstance(x, bool)` on integer fields since `bool` subclasses `int` in Python!), enum value, and `module_path` structural constraint. A `folded_duplicate_pr_count` on a suppressed module fails the exact-key check.
* Recursively scan every string key and string value in the raw parsed JSON tree BEFORE or DURING structural validation against:
* `RULE_CONTROL_CHAR`: `\r` or `\n`
* `RULE_FORBIDDEN_EMAIL`: `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`
* `RULE_FORBIDDEN_HANDLE`: `(?:^|\s)@[A-Za-z0-9_-]{2,}` (a handle at the start of a string or after whitespace. A `@` inside a path, such as `packages/@acme/core`, is not a handle. A module path that itself starts with `@` fails this rule; see README troubleshooting)
* `RULE_FORBIDDEN_HEX_DIGEST`: `(?:^|[^0-9a-fA-F])(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?:$|[^0-9a-fA-F])`
* `RULE_FORBIDDEN_DIFF_OR_CODE`: `(?:@@ |^\+\+\+ |^--- |diff --git|\bdef\s+\w+\s*\(|\bfunction\s+\w*\s*\(|\bclass\s+\w+[\s:(]|\bSELECT\s+.+\s+FROM\b|[{};])`, with one exception for a route placeholder in a module path:
  * The exception applies only to the value of `module_path` in an object that is a direct element of `tier_2_modules` (parent path `$.tier_2_modules[n]`). It never applies to a key, to any other value, or to a string nested anywhere else (a list under `module_path`, an object inside a list inside `tier_2_modules`); those are checked by the full pattern.
  * A route placeholder is `\{[A-Za-z0-9_.-]{1,64}\}`: one brace pair holding 1 to 64 letters, digits, `_`, `.` or `-` and nothing else (so `{id}` and `{session_id}` pass; `{}`, `{ id }`, `{{id}}`, `{"a":1}`, `{a:1}` and `{a;b}` do not).
  * For such a value every rule is checked on three texts: the value as it is, the value with its placeholders removed, and the value with each placeholder replaced by its name. The value as it is is checked against the pattern with the bare braces left out, so `;` and every other marker still fail. The other two texts hold no placeholder, so they are checked against the full pattern: any brace that is not part of a placeholder still fails, and a marker cannot hide behind, inside or across placeholders (so `docs/{class} Foo:` and `docs/{cl}{ass} Foo:` fail). The other four rules run on the same three texts, so a digest, an email address or a handle inside, next to or split over placeholders is still caught. A failure of this rule is still reported as `RULE_FORBIDDEN_DIFF_OR_CODE` at `$.tier_2_modules[n].module_path`; a failure of another rule under that rule's own ID at the same path.


* **Strict Non-Echoing Error Rule:** If any check fails, **never include the offending key text or value text in the exception or stderr log**. If an unknown dictionary key fails the whitelist or regex check, represent its location as `$.<unknown_key>` (never `$."leaked_key"`). Unlink the JSON file unless `keep_on_fail=True`, print `[FIRMSAFE-VERIFY-FAIL] rule=<RULE_ID> path=<SAFE_JSON_PATH>` to `stderr`, and return exit code **`2`**.
* **Cryptographic Receipt on Pass:** Compute the SHA-256 hex digest of the raw verified file bytes, print `[FIRMSAFE-VERIFY-PASS] verifier=0.1.0 sha256=<digest>` to `stdout`, and return exit code **`0`**.

#### C. `scripts/verify_export.py` (Standalone Launcher)

```python
#!/usr/bin/env python3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from firmsafe.verify_export import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())

```

---

### 4.9 Markdown Reporter & Table Escaping (`src/firmsafe/report.py`)

* **`escape_md_cell(value: str) -> str`:** Replace `\` with `\\`, `|` with `\|`, a backtick with `` `\` ``, `<` with `&lt;`, `>` with `&gt;`, and strip `\r`/`\n` so arbitrary repository directory names can never break Markdown tables or inject HTML.
* **`firmsafe-report.md` Sections:**
1. **Run Metadata & Privacy Notice:** Window days, policy mode, analyzed PR counts, and exact disclosure: *"GitHub login strings and commit hashes were processed transiently in volatile memory using a per-run random 256-bit HMAC key discarded at exit. Zero personal data or source code diffs are persisted in this artifact; metrics are suppressed wherever fewer than 3 distinct human contributors (180d) or fewer than 3 large Tier-2 PRs (`window_days`) exist, supporting EU Works-Council (`BetrVG § 87(1)(6)`) co-determination requirements."*
2. **Tier-2 Module Review-Compression Table** (using `escape_md_cell(m.module_path)`). Include `Large Tier 2 PRs` (distinct changes), `Copied PRs folded`, and the four review metrics. Suppressed rows keep no numeric cells. Below the table, explain the deletion-dominated boundary, copy folding, earliest-PR evidence and that rates use distinct changes as their denominator.
3. **Dual SOC 2 Governance Crosswalk Table:** Two explicit columns—**`Active 2017/2022 AICPA SOC 2 (CC8.1 Change Management)`** and **`AICPA Proposed 2027 TSC Exposure Draft (Released Oct 28, 2026 — Subject to Final Approval: CC7.1–CC7.3 Change Management & CC8.1 Third-Party/AI Component Risk)`**.
4. **Operational Next Step:** Recommends a 30-minute voluntary pair **AI-Outage Blackout Drill** (logging runbook gaps only) for any module marked `HIGH_REVIEW_COMPRESSION`.



---

### 4.10 CLI & Hash-Pinned Composite GitHub Action (`src/firmsafe/cli.py` & `action.yml`)

* **CLI Subcommands:**
* `firmsafe init-policy [--output COGNITIVE.md] [--force]`
* `firmsafe scan [--repo OWNER/REPO] [--policy COGNITIVE.md] [--heuristic-tiers] [--days 90] [--max-api-requests 800] [--out-json firmsafe-summary.json] [--out-md firmsafe-report.md] [--fail-on-high-risk]`
* Order of execution: load policy (exit `3` on error) → run GitHub scan (exit `4` on API/budget error) → write JSON → run `verify_file(out_json, keep_on_fail=False)` (exit `2` on failure before writing Markdown) → write Markdown → return `1` if `--fail-on-high-risk` and any module is `HIGH_REVIEW_COMPRESSION`, else `0`.


* `firmsafe verify-export PATH [--keep-on-fail]` → returns `0`, `2` (verification fail), or `3` (missing/unreadable file).


* **`action.yml`:**
* Installs **only** hash-pinned `PyYAML` wheels via `python -m pip install --require-hashes --only-binary=:all: --no-deps -r "${{ github.action_path }}/requirements-action.txt"`.
* Runs `PYTHONPATH="${{ github.action_path }}/src" python -m firmsafe scan ...`.
* Runs `python "${{ github.action_path }}/scripts/verify_export.py" "${{ inputs.out_json }}"` as a separate, independently visible CI step.
* Appends `firmsafe-report.md` to `$GITHUB_STEP_SUMMARY` and uploads both artifacts via `actions/upload-artifact@v4` whenever the scan wrote a verified export: the scan step ended with exit `0` or `1` and the verification step passed. This includes a job that `fail-on-high-risk` then fails. When the verification step fails, nothing is appended or uploaded, and that step fails the job.



---

## 5. Mandatory Offline Test Suite (`tests/`)

1. **`tests/conftest.py`:**
* `@pytest.fixture(autouse=True)` blocking `socket.socket.connect` and `socket.create_connection` across all tests.
* Factory helpers for building `PullRequestRecord`, `CommitEvent`, `ReviewEvent`, and `CommentEvent` with explicit UTC timestamps.


2. **`tests/test_policy.py`:**
* Tests every row of the Section 4.4B Glob Decision Table, specifically verifying `db/**/migration.sql` matches **both** `db/migration.sql` (zero intermediate dirs) and `db/2026/01/migration.sql` (multiple dirs) while rejecting `db_v2/migration.sql`.
* Verifies `module_path` normalization (`"services/billing/**"` → `"services/billing"`, root file → `"_root"`, heuristic `"services/billing/stripe/a.py"` → `"services/billing"`).
* Verifies `PolicyConfigError` when `min_distinct_contributors_k` or `min_large_prs_n` is set to `2`.


3. **`tests/test_metrics.py`:**
* **Dual Suppression:** Verifies `k=2, N=5` emits `SUPPRESSED_K_ANONYMITY` with zero numbers, and `k=4, N=2` emits `SUPPRESSED_LOW_SAMPLE` with zero numbers. Copy folding can itself reduce a sample below `N`; a suppressed module then publishes neither its change count nor its folded-copy count.
* **Change eligibility and copy folding:** Verifies the deletion-dominated boundary (zero additions, exactly 1%, and just above 1%), exact-statistic copies across different authors, same-author nested change sets, transitive copy groups, earliest-PR review evidence, input-order independence, and that same paths with different statistics and authors do not fold. A reported module publishes its folded-copy count; a suppressed one does not.
* **Rebase vs. Rubber-Stamp Fixtures:**
* *Fixture A (Post-open pure rebase):* PR opened `09:00` (`authored_at=08:55`), rebased at `13:00` (`committed_at=13:00`, `authored_at=08:55`), approved `13:01` with 0 comments → `latency_min == 241.0` (not flagged as `<3m` fast approval) and `has_post_review_commit == False` even if a comment occurred at `11:00`.
* *Fixture B (Friday local commit, Monday open & cold rubber stamp):* `authored_at=Fri 17:00`, `pr.created_at=Mon 09:00`, `t_approval=Mon 09:01` → `latency_min == 1.0` (flagged as fast uncommented approval).


* **Co-Author Filter & Zero-Approval Median:** Verifies human `Co-Authored-By` exempts pair PRs while `Co-Authored-By: Claude <noreply@anthropic.com>` does not; verifies 3 qualifying PRs merged without `APPROVED` reviews yield `median_last_push_to_approval_min is None`.


4. **`tests/test_ingest_github.py`:**
* Mocks `urllib.request.OpenerDirector.open` (the client's own no-redirect opener): verifies the quota abort from the response headers (`x-ratelimit-remaining: 10` → exit `4` after the listing request alone, and `/rate_limit` is never requested; malformed quota headers are ignored and never printed), `--max-api-requests 5` budget abort (exit `4`), that the window is listed before any file request, the early warning for a long scan (delivered before any file request, with the numbers of the latest response, not delivered when the scan fits), the conversation comments read from `/repos/{owner}/{repo}/issues/{n}/comments` for Tier-2 PRs only (author and bot comments kept as events, text never read), HTTP `429` immediate abort without calling `time.sleep`, immediate `.pop("patch")` scrubbing, and zero `/reviews`, `/comments` or `/commits` calls on non-Tier-2 PRs. Also verifies no-setup discovery: `CODEOWNERS` paths and branch-rule paths becoming modules with `basis: "CODEOWNERS"` or `"BRANCH_RULE"`, the file tree yielding workflow, deployment and migration modules, a repository with neither still scanning by keyword, discovery requests counting against the request budget, and that owners named in `CODEOWNERS` never reach a record.


5. **`tests/test_verify_and_cli.py`:**
* **AST Stdlib Isolation Test:** Parses `src/firmsafe/__init__.py`, `src/firmsafe/verify_export.py`, and `scripts/verify_export.py` via `ast.parse` and asserts every imported root module is in `sys.stdlib_module_names` (plus `firmsafe` inside `scripts/verify_export.py`).
* **Schema-Verifier Parity Test:** Loads `schemas/firmsafe-summary.schema.json` and asserts exact key-set equality against `verify_export.py`'s `frozenset` constants.
* **Non-Echoing Poisoned Payloads:** Tests 7 poisoned files (email in `module_path`, `@alice` handle, 40-char SHA, diff hunk `@@ -1,2 +1,2 @@`, leaked numeric field on a suppressed module, boolean `true` disguised as integer, and secret inside an unknown root key `{"sk_live_secret_999": 1}`), asserting exit code `2`, file deletion, and `secret_text not in stderr and secret_text not in stdout`.
* **Markdown Escaping & CLI Exit Codes:** Verifies `module_path` containing `services/a|b` and ``tick`` renders escaped in `firmsafe-report.md`, and tests CLI exit codes `0`, `1`, `2`, `3`, and `4`.
