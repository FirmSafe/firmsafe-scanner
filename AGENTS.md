# FirmSafe Engineering Contract

`firmsafe` is an InfoSec-auditable CLI and Composite GitHub Action that measures Tier-2 Pull Request review compression without persisting source code or personal data to output artifacts. These invariants are what keep it auditable, so every change must keep them, whether a person or a coding agent makes the change. The detailed specification is in `SPEC.md` and the user documentation is in `README.md`.

## Non-Negotiable Invariants
1. **Supply-Chain & Stdlib Isolation:**
   - Target Python `>=3.11`.
   - `pyproject.toml` runtime `dependencies` MUST contain ONLY `PyYAML==6.0.2` (or `>=6.0.2,<7.0`), with `requirements-action.txt` pinning exact `--require-hashes` wheel digests for CI execution.
   - `src/firmsafe/__init__.py`, `src/firmsafe/verify_export.py`, and `scripts/verify_export.py` MUST import ONLY Python 3.11 standard library modules (plus `firmsafe.verify_export` inside the launcher). Never import `yaml` at package root so `python scripts/verify_export.py` works with zero installed packages.
2. **Network Boundaries:**
   - Zero telemetry, analytics, or outbound requests except inside `src/firmsafe/ingest_github.py` to `GITHUB_API_URL` (default `https://api.github.com`).
   - All tests execute with a mandatory `autouse` socket-blocking fixture.
   - Never call `time.sleep()` on HTTP 403/429 rate limits; abort immediately with exit code `4`.
3. **Immediate Diff Scrubbing:**
   - On every item returned by `/repos/{owner}/{repo}/pulls/{number}/files`, immediately `.pop("patch", None)`, `.pop("raw_url", None)`, `.pop("blob_url", None)`, and `.pop("contents_url", None)` before building `FileStat`.
   - No class in `models.py` may contain fields for diffs, file contents, raw logins, or raw commit SHAs.
4. **Volatile Pseudonymization & Dual Suppression (`k >= 3` AND `N >= 3`):**
   - Process GitHub login strings and commit SHAs transiently in volatile memory via `EphemeralPseudonymizer` (`os.urandom(32)` per-process HMAC-SHA256 key, discarded at exit). Persist zero personal data to disk.
   - Canonical `module_path` values are normalized POSIX directory prefixes without globs or leading/trailing slashes (e.g., `"services/billing"` or `"_root"`).
   - Suppress all numeric metrics on any Tier-2 module with fewer than `min_distinct_contributors_k` (floor `3`) distinct human contributors over 180 days (`status: "SUPPRESSED_K_ANONYMITY"`) OR fewer than `min_large_prs_n` (floor `3`) qualifying large Tier-2 PRs in the scan window (`status: "SUPPRESSED_LOW_SAMPLE"`).
5. **Non-Echoing Verifier Failures:**
   - `verify_export.py` MUST NEVER interpolate or echo any key name or value from an untrusted JSON file into `stderr` or `stdout`. Log only fixed rule IDs and sanitized structural paths (e.g., `$.tier_2_modules[0].module_path` or `$.<unknown_key>`).

