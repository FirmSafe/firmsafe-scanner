# FirmSafe Engineering Contract

`firmsafe` is an InfoSec-auditable CLI and Composite GitHub Action that measures critical code path Pull Request review compression without persisting source code or personal data to output artifacts. These invariants are what keep it auditable, so every change must keep them, whether a person or a coding agent makes the change. The detailed specification is in `SPEC.md` and the user documentation is in `README.md`.

## Non-Negotiable Invariants
1. **Supply-Chain & Stdlib Isolation:**
   - Target Python `>=3.11`.
   - `pyproject.toml` runtime `dependencies` MUST contain ONLY `PyYAML==6.0.2` (or `>=6.0.2,<7.0`), with `requirements-action.txt` pinning exact `--require-hashes` wheel digests for CI execution.
   - `src/firmsafe/__init__.py`, `src/firmsafe/verify_export.py`, and `scripts/verify_export.py` MUST import ONLY Python 3.11 standard library modules (plus `firmsafe.verify_export` inside the launcher). Never import `yaml` at package root so `python scripts/verify_export.py` works with zero installed packages.
2. **Network Boundaries:**
   - Zero telemetry, analytics, or outbound requests except requests inside `src/firmsafe/ingest_github.py` to `GITHUB_API_URL` (default `https://api.github.com`), `src/firmsafe/vcs/gitlab.py` to `GITLAB_API_URL` (default `https://gitlab.com/api/v4`), only when the safe lane is on and a provider is configured, the model provider modules under `src/firmsafe/lanes/safe/providers/` to the model endpoint the user configured with `FIRMSAFE_LLM_PROVIDER` / `FIRMSAFE_LLM_BASE_URL`, and, only when `--push-receipt` and `FIRMSAFE_LEDGER_TOKEN` are explicitly given, `src/firmsafe/sync/ledger_client.py` to the ledger endpoint the user configured with `--endpoint` / `FIRMSAFE_LEDGER_URL`. Requests go only to the API host, model endpoint or ledger endpoint that the user configured.
   - Tokens reach only their configured API host. `GITHUB_TOKEN` is sent only to `GITHUB_API_URL`; `GITLAB_TOKEN` or `CI_JOB_TOKEN` is sent only to `GITLAB_API_URL`; `FIRMSAFE_LLM_API_KEY` is sent only to the configured model endpoint; `FIRMSAFE_LEDGER_TOKEN` is sent only to the configured ledger endpoint. None is ever logged, echoed, stored or exported, and a redirect to another host must never carry one. Ledger sync verifies the export again before sending and sends only the verified export bytes with the `X-FirmSafe-SHA256` header. Only sanitized diff text leaves the runner for a model call; sensitive files, secret values and high-entropy tokens are removed before egress, and model output is untrusted structured data whose control IDs, file paths and line numbers are checked deterministically before anything is kept.
   - All tests execute with a mandatory `autouse` socket-blocking fixture.
   - Never call `time.sleep()` on HTTP 403/429 rate limits or on GitLab `RateLimit-Remaining` or `Retry-After` headers; abort immediately with exit code `4`.
3. **Immediate Diff Scrubbing:**
   - On every item returned by `/repos/{owner}/{repo}/pulls/{number}/files`, immediately `.pop("patch", None)`, `.pop("raw_url", None)`, `.pop("blob_url", None)`, and `.pop("contents_url", None)` before building `FileStat`.
   - On every change returned by GitLab `/projects/:id/merge_requests/:iid/changes`, immediately remove `diff` and any content URLs before building `ChangedFile`.
   - Exception: while the safe lane is explicitly enabled (`include_patches=True`), file patches may be held in memory for that run only. The safe lane is off by default, every file URL is still removed at once, and patches are never written to models, exports or checkpoints.
   - No class in `models.py` may contain fields for diffs, file contents, raw logins, or raw commit SHAs.
4. **Volatile Pseudonymization & Dual Suppression (`k >= 3` AND `N >= 3`):**
   - Process GitHub and GitLab login strings and commit SHAs transiently in volatile memory via `EphemeralPseudonymizer` (`os.urandom(32)` per-process HMAC-SHA256 key, discarded at exit). Persist zero personal data to disk.
   - Exception: when `--checkpoint-file` is explicitly enabled, the checkpoint carries a checkpoint-scoped random 256-bit HMAC key so tokens of partial results stay consistent across resumed runs. The checkpoint is written with owner-only permissions, holds only scan parameters, the resume position, that key and pseudonymized partial results, never holds account names, commit hashes, titles, file contents or diffs, is never exported, and is deleted when the scan completes.
   - Canonical `module_path` values are normalized POSIX directory prefixes without globs or leading/trailing slashes (e.g., `"services/billing"` or `"_root"`).
   - Suppress all numeric metrics on any critical code path module with fewer than `min_distinct_contributors_k` (floor `3`) distinct human contributors over 180 days (`status: "SUPPRESSED_K_ANONYMITY"`) OR fewer than `min_large_prs_n` (floor `3`) qualifying large critical code path PRs in the scan window (`status: "SUPPRESSED_LOW_SAMPLE"`).
5. **Non-Echoing Verifier Failures:**
   - `verify_export.py` MUST NEVER interpolate or echo any key name or value from an untrusted JSON file into `stderr` or `stdout`. Log only fixed rule IDs and sanitized structural paths (e.g., `$.critical_path_modules[0].module_path` or `$.<unknown_key>`).

