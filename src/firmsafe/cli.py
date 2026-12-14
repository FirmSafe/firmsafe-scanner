"""Command line entry point: init-policy, scan, verify-export (SPEC.md 4.10)."""

from __future__ import annotations

import argparse
import dataclasses
import os
import sys
from pathlib import Path

from firmsafe.ingest_github import GitHubClient
from firmsafe.metrics import compute_module_reports
from firmsafe.models import (
    EXIT_API_BUDGET,
    EXIT_CONFIG_ERROR,
    EXIT_HIGH_RISK,
    EXIT_OK,
    ApiBudgetError,
    CognitivePolicy,
    PolicyConfigError,
)
from firmsafe.policy import heuristic_policy, load_policy
from firmsafe.report import build_summary, write_json, write_markdown
from firmsafe.verify_export import verify_file

DEFAULT_POLICY_PATH = "COGNITIVE.md"
DEFAULT_OUT_JSON = "firmsafe-summary.json"
DEFAULT_OUT_MD = "firmsafe-report.md"
DEFAULT_MAX_API_REQUESTS = 800

INIT_POLICY_TEMPLATE = """---
# Review policy for this repository (firmsafe v0.1).
# Edit the paths below. Every comment line is ignored by firmsafe.
spec_version: "0.1" # Policy format version. Use "0.1".
policy_owner: "platform-team" # Team that maintains this policy. Use a team name, never a person's name.
window_days: 90 # Scan window in days. --days overrides it.
privacy:
  min_distinct_contributors_k: 3 # A module needs at least this many distinct people before any number is shown. Cannot go below 3.
  min_large_prs_n: 3 # A module needs at least this many large Tier 2 pull requests. Cannot go below 3.
  contributor_window_days: 180 # Days looked back to count contributors. Cannot go below 90.
thresholds:
  large_pr_net_loc: 200 # Added plus deleted lines in one module that make a pull request large.
  fast_approval_minutes: 3.0 # An uncommented approval within this many minutes counts as fast.
tiers:
  tier_2_critical:
    paths:
      # Critical directories. Put specific patterns before broad ones.
      # "*" matches a file name, "**" matches any number of folders, and a trailing "/**" means the whole folder.
      - "services/billing/**"
      - "services/auth/**"
      - "db/migrations/**"
exclusions:
  bot_authors:
    - "dependabot[bot]"
    - "renovate[bot]"
  generated_and_lockfiles:
    # Files that are ignored entirely. When this key is omitted, a standard list applies.
    - "**/package-lock.json"
    - "**/pnpm-lock.yaml"
---
# Review policy for this repository

Describe your review rules here in plain language.
"""


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on bad flags; firmsafe reserves 2 for a verification failure."""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(EXIT_CONFIG_ERROR, f"firmsafe: error: {message}\n")


def _window_days(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a whole number from 1 to 366") from None
    if not 1 <= value <= 366:
        raise argparse.ArgumentTypeError("must be from 1 to 366")
    return value


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a positive whole number") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be a positive whole number")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="firmsafe", description="Measure review depth of large pull requests to critical paths.")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    init = commands.add_parser("init-policy", help="write a commented COGNITIVE.md to start from")
    init.add_argument("--output", default=DEFAULT_POLICY_PATH, help="where to write the policy (default: COGNITIVE.md)")
    init.add_argument("--force", action="store_true", help="overwrite an existing file")
    init.set_defaults(handler=_cmd_init_policy)

    scan = commands.add_parser("scan", help="scan a repository and write the summary and report")
    scan.add_argument("--repo", default=None, help="OWNER/REPO to scan (default: $GITHUB_REPOSITORY)")
    scan.add_argument("--policy", default=DEFAULT_POLICY_PATH, help="path to the policy file")
    scan.add_argument(
        "--heuristic-tiers",
        action="store_true",
        help="scan without a policy file, using what the repository declares, its file tree and folder keywords",
    )
    scan.add_argument("--days", type=_window_days, default=None, help="scan window in days, 1 to 366")
    scan.add_argument(
        "--max-api-requests",
        type=_positive_int,
        default=DEFAULT_MAX_API_REQUESTS,
        help="hard limit on GitHub API requests (default: 800)",
    )
    scan.add_argument("--out-json", default=DEFAULT_OUT_JSON, help="summary file to write")
    scan.add_argument("--out-md", default=DEFAULT_OUT_MD, help="report file to write")
    scan.add_argument(
        "--fail-on-high-risk",
        action="store_true",
        help="exit with code 1 when any module is flagged HIGH_REVIEW_COMPRESSION",
    )
    scan.set_defaults(handler=_cmd_scan)

    verify = commands.add_parser("verify-export", help="verify a summary export")
    verify.add_argument("path", help="path to the summary file")
    verify.add_argument("--keep-on-fail", action="store_true", help="do not delete the file when it fails")
    verify.set_defaults(handler=_cmd_verify_export)
    return parser


def _fail_config(message: str) -> int:
    print(f"[FIRMSAFE-CONFIG] {message}", file=sys.stderr, flush=True)
    return EXIT_CONFIG_ERROR


def _warn(message: str) -> None:
    """Show a warning from the scan while it runs, such as one about its size."""
    print(f"[FIRMSAFE-QUOTA] {message}", file=sys.stderr, flush=True)


def _cmd_init_policy(args: argparse.Namespace) -> int:
    target = Path(args.output)
    if target.exists() and not args.force:
        return _fail_config(f"{args.output} already exists; use --force to overwrite it")
    try:
        target.write_text(INIT_POLICY_TEMPLATE, encoding="utf-8")
    except OSError as error:
        return _fail_config(f"cannot write {args.output}: {error.strerror or error}")
    print(f"[FIRMSAFE-INIT] wrote {args.output}; edit tier_2_critical.paths", file=sys.stderr, flush=True)
    return EXIT_OK


def _load_policy(path: str, heuristic: bool) -> tuple[CognitivePolicy | None, int | None]:
    """Load the policy. With --heuristic-tiers, a missing or invalid policy falls back."""
    try:
        return load_policy(path), None
    except PolicyConfigError as error:
        if not heuristic:
            return None, _fail_config(f"policy {path} could not be used: {error}")
        print(
            f"[FIRMSAFE-CONFIG] policy {path} could not be used ({error}); "
            "scanning with built-in patterns because --heuristic-tiers is set",
            file=sys.stderr,
            flush=True,
        )
        return None, None


def _cmd_scan(args: argparse.Namespace) -> int:
    policy, failure = _load_policy(args.policy, args.heuristic_tiers)
    if failure is not None:
        return failure
    if policy is None:
        policy = heuristic_policy()

    if args.days is not None:
        policy = dataclasses.replace(policy, window_days=args.days)

    repo = args.repo or os.environ.get("GITHUB_REPOSITORY")
    if not repo:
        return _fail_config("--repo is required when GITHUB_REPOSITORY is not set")

    try:
        client = GitHubClient(max_api_requests=args.max_api_requests)
    except PolicyConfigError as error:
        return _fail_config(str(error))
    try:
        result = client.scan(repo, policy, warn=_warn)
    except PolicyConfigError as error:
        return _fail_config(str(error))
    except ApiBudgetError as error:
        print(f"[FIRMSAFE-API] {error}", file=sys.stderr, flush=True)
        return EXIT_API_BUDGET

    # The effective policy, widened by no-setup discovery in heuristic mode.
    reports = compute_module_reports(
        result.records, result.policy, result.metrics_cutoff, result.privacy_cutoff
    )
    summary = build_summary(result, reports)
    try:
        write_json(args.out_json, summary)
    except OSError as error:
        return _fail_config(f"cannot write {args.out_json}: {error.strerror or error}")

    # The export is verified before the report is written; a failing export is removed.
    verified = verify_file(args.out_json, keep_on_fail=False)
    if verified != EXIT_OK:
        return verified

    try:
        write_markdown(args.out_md, summary)
    except OSError as error:
        return _fail_config(f"cannot write {args.out_md}: {error.strerror or error}")

    if args.fail_on_high_risk and any(r.risk_flag == "HIGH_REVIEW_COMPRESSION" for r in reports):
        return EXIT_HIGH_RISK
    return EXIT_OK


def _cmd_verify_export(args: argparse.Namespace) -> int:
    return verify_file(args.path, keep_on_fail=args.keep_on_fail)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "handler", None) is None:
        parser.print_usage(sys.stderr)
        parser.exit(EXIT_CONFIG_ERROR, "firmsafe: error: a command is required (init-policy, scan or verify-export)\n")
    handler = args.handler
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
