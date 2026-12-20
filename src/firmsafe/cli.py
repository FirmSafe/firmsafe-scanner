"""Command line entry point: init-policy, scan, verify-export (SPEC.md 4.10)."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import os
import subprocess
import sys
import webbrowser
from datetime import datetime, timedelta, timezone
from pathlib import Path

from firmsafe.ingest_github import GitHubClient, ScanResult
from firmsafe.lanes.safe.evaluator import run_safe_lane
from firmsafe.lanes.safe.providers import build_provider_from_env
from firmsafe.lanes.yours import run_yours_lane
from firmsafe.metrics import compute_module_reports
from firmsafe.models import (
    EXIT_API_BUDGET,
    EXIT_CONFIG_ERROR,
    EXIT_HIGH_RISK,
    EXIT_OK,
    EXIT_VERIFY_FAIL,
    ApiBudgetError,
    CognitivePolicy,
    PolicyConfigError,
    SafeLaneResult,
    YoursLaneResult,
)
from firmsafe.policy import heuristic_policy, load_policy
from firmsafe.report import (
    build_summary,
    build_summary_v2,
    render_inline_comment,
    render_summary_comment,
    write_json,
    write_markdown,
    write_sarif,
)
from firmsafe.sync.ledger_client import (
    ledger_endpoint_from_env,
    normalize_endpoint,
    push_verified_receipt,
    read_ledger_token,
)
from firmsafe.vcs.diff_parser import parse_diff, parse_file_patch
from firmsafe.vcs.github import GitHubProvider
from firmsafe.vcs.gitlab import GitLabClient, GitLabProvider
from firmsafe.verify_export import RULE_JSON_PARSE, verify_file
from firmsafe.viewer import (
    ViewerLoadError,
    ViewerRenderError,
    ViewerVerificationError,
    build_demo_bundle,
    build_empty_shell_bundle,
    load_bundle,
    render_dashboard,
    truncate_title,
)

DEFAULT_POLICY_PATH = "COGNITIVE.md"
DEFAULT_OUT_JSON = "firmsafe-summary.json"
DEFAULT_OUT_MD = "firmsafe-report.md"
DEFAULT_OUT_HTML = "firmsafe-dashboard.html"
DEFAULT_MAX_API_REQUESTS = 800
MAX_LOCAL_DIFF_BYTES = 64 * 1024 * 1024
GIT_DIFF_TIMEOUT_SEC = 60
LANES = frozenset({"oversight", "yours", "safe"})

INIT_POLICY_TEMPLATE = """---
# Review policy for this repository (firmsafe v0.1).
# Edit the paths below. Every comment line is ignored by firmsafe.
spec_version: "0.1" # Policy format version. Use "0.1".
policy_owner: "platform-team" # Team that maintains this policy. Use a team name, never a person's name.
window_days: 90 # Scan window in days. --days overrides it.
privacy:
  min_distinct_contributors_k: 3 # A module needs at least this many distinct people before any number is shown. Cannot go below 3.
  min_large_prs_n: 3 # A module needs at least this many large critical code path pull requests. Cannot go below 3.
  contributor_window_days: 180 # Days looked back to count contributors. Cannot go below 90.
thresholds:
  large_pr_net_loc: 200 # Added plus deleted lines in one module that make a pull request large.
  fast_approval_minutes: 3.0 # An uncommented approval within this many minutes counts as fast.
critical_paths:
  # Critical code path directories. Put specific patterns before broad ones.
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
    scan.add_argument("--repo", default=None, help="OWNER/REPO or GitLab project path to scan")
    scan.add_argument(
        "--provider",
        choices=("github", "gitlab"),
        default="github",
        help="version control provider (default: github)",
    )
    scan.add_argument("--policy", default=DEFAULT_POLICY_PATH, help="path to the policy file")
    scan.add_argument(
        "--heuristic-critical-paths",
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
        "--checkpoint-file",
        default=None,
        help="resume or write a scan checkpoint file on exit code 4 (deleted when the scan completes)",
    )
    scan.add_argument(
        "--fail-on-high-risk",
        action="store_true",
        help="exit with code 1 when any module is flagged HIGH_REVIEW_COMPRESSION",
    )
    scan.add_argument(
        "--mode",
        choices=("internal", "diligence"),
        default=None,
        help="privacy mode; diligence also requires --authorize-diligence-export",
    )
    scan.add_argument(
        "--authorize-diligence-export",
        action="store_true",
        help="explicitly authorize an aggregate diligence export with --mode diligence",
    )
    scan.add_argument(
        "--sbom",
        action="append",
        default=[],
        help="path to an SBOM file for the yours lane (repeatable)",
    )
    scan.add_argument(
        "--push-receipt",
        action="store_true",
        help="push the verified export to the configured ledger (also needs FIRMSAFE_LEDGER_TOKEN)",
    )
    scan.add_argument(
        "--endpoint",
        "--ledger-endpoint",
        dest="endpoint",
        default=None,
        help="ledger endpoint URL for --push-receipt (default: FIRMSAFE_LEDGER_URL)",
    )
    scan.set_defaults(handler=_cmd_scan)

    check = commands.add_parser("check-pr", help="check one pull or merge request")
    check.add_argument("--pr", type=_positive_int, default=None, help="pull or merge request number")
    check.add_argument(
        "--local-diff",
        default=None,
        help="read a unified diff from a file path or a git diff range such as main..HEAD",
    )
    check.add_argument(
        "--provider",
        choices=("github", "gitlab"),
        default="github",
        help="version control provider (default: github)",
    )
    check.add_argument("--repo", default=None, help="OWNER/REPO or GitLab project path")
    check.add_argument("--policy", default=DEFAULT_POLICY_PATH, help="path to the policy file")
    check.add_argument(
        "--heuristic-critical-paths",
        action="store_true",
        help="check without a policy file, using what the repository declares, its file tree and folder keywords",
    )
    check.add_argument("--days", type=_window_days, default=None, help="window in days, 1 to 366")
    check.add_argument("--lanes", default="safe,yours", help="comma-separated lanes to run")
    check.add_argument("--post-comments", action="store_true", help="post comments to the pull or merge request")
    check.add_argument("--sarif", default=None, help="write SARIF findings to this path")
    check.add_argument(
        "--max-api-requests",
        type=_positive_int,
        default=DEFAULT_MAX_API_REQUESTS,
        help="hard limit on API requests (default: 800)",
    )
    check.add_argument("--out-json", default=DEFAULT_OUT_JSON, help="summary file to write")
    check.add_argument("--out-md", default=DEFAULT_OUT_MD, help="report file to write")
    check.add_argument(
        "--mode",
        choices=("internal", "diligence"),
        default=None,
        help="privacy mode; diligence also requires --authorize-diligence-export",
    )
    check.add_argument(
        "--authorize-diligence-export",
        action="store_true",
        help="explicitly authorize an aggregate diligence export with --mode diligence",
    )
    check.add_argument(
        "--sbom",
        action="append",
        default=[],
        help="path to an SBOM file for the yours lane (repeatable)",
    )
    check.add_argument(
        "--push-receipt",
        action="store_true",
        help="push the verified export to the configured ledger (also needs FIRMSAFE_LEDGER_TOKEN)",
    )
    check.add_argument(
        "--endpoint",
        "--ledger-endpoint",
        dest="endpoint",
        default=None,
        help="ledger endpoint URL for --push-receipt (default: FIRMSAFE_LEDGER_URL)",
    )
    check.set_defaults(handler=_cmd_check_pr)

    verify = commands.add_parser("verify-export", help="verify a summary export")
    verify.add_argument("path", help="path to the summary file")
    verify.add_argument("--keep-on-fail", action="store_true", help="do not delete the file when it fails")
    verify.set_defaults(handler=_cmd_verify_export)

    sync = commands.add_parser("sync", help="verify an export again and push its receipt to a ledger")
    sync.add_argument("path", help="path to the summary file")
    sync.add_argument(
        "--push-receipt",
        action="store_true",
        help="explicitly enable receipt push (required; also needs FIRMSAFE_LEDGER_TOKEN)",
    )
    sync.add_argument(
        "--endpoint",
        "--ledger-endpoint",
        dest="endpoint",
        default=None,
        help="ledger endpoint URL (default: FIRMSAFE_LEDGER_URL)",
    )
    sync.set_defaults(handler=_cmd_sync)

    render = commands.add_parser(
        "render", help="render verified receipts into one zero-egress HTML dashboard"
    )
    render.add_argument(
        "inputs",
        nargs="*",
        metavar="RECEIPT",
        help="receipt files or directories of .json receipts (directories are not recursive)",
    )
    render.add_argument(
        "-o",
        "--output",
        default=DEFAULT_OUT_HTML,
        help=f"dashboard HTML path, or - for standard output (default: {DEFAULT_OUT_HTML})",
    )
    render.add_argument(
        "--title",
        default=None,
        help="plain-text report title, at most 120 characters",
    )
    render.add_argument(
        "--demo",
        nargs="?",
        const="fintech",
        choices=("fintech", "ai-saas", "diligence"),
        default=None,
        help="render a synthetic demo preset (fintech when no preset is given)",
    )
    render.add_argument(
        "--empty-shell",
        action="store_true",
        help="render an empty dropzone shell with one embedded synthetic demo set",
    )
    render.add_argument(
        "--no-benchmark-overlay",
        action="store_true",
        help="hide the public benchmark reference overlay",
    )
    render.add_argument(
        "--open",
        dest="open_browser",
        action="store_true",
        help="open the written local HTML file in the default browser",
    )
    render.set_defaults(handler=_cmd_render)
    return parser


def _fail_config(message: str) -> int:
    print(f"[FIRMSAFE-CONFIG] {message}", file=sys.stderr, flush=True)
    return EXIT_CONFIG_ERROR


def _warn(message: str) -> None:
    """Show a warning from the scan while it runs, such as one about its size."""
    print(f"[FIRMSAFE-QUOTA] {message}", file=sys.stderr, flush=True)


def _effective_mode(args: argparse.Namespace, policy: CognitivePolicy) -> str:
    requested = args.mode if getattr(args, "mode", None) is not None else policy.mode
    authorized = bool(getattr(args, "authorize_diligence_export", False))
    if requested == "diligence":
        if getattr(args, "mode", None) != "diligence":
            raise PolicyConfigError(
                "diligence mode requires --mode diligence and --authorize-diligence-export"
            )
        if not authorized:
            raise PolicyConfigError("--mode diligence requires --authorize-diligence-export")
        return "diligence"
    if authorized:
        raise PolicyConfigError("--authorize-diligence-export requires --mode diligence")
    return "internal"


def _use_v2_schema(args: argparse.Namespace, policy: CognitivePolicy, mode: str) -> bool:
    return (
        policy.schema_version == "0.2.0"
        or mode == "diligence"
        or getattr(args, "mode", None) is not None
    )


def _policy_sha256(args: argparse.Namespace, policy: CognitivePolicy) -> str:
    path = Path(getattr(args, "policy", "") or "")
    if policy.policy_mode == "explicit" and str(path) and path.is_file():
        try:
            return hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            pass
    from firmsafe.vcs.checkpoint import policy_fingerprint

    return policy_fingerprint(policy)


def _yours_result(
    args: argparse.Namespace,
    policy: CognitivePolicy,
    lanes: tuple[str, ...] | None = None,
) -> YoursLaneResult:
    if lanes is not None and "yours" not in lanes:
        return YoursLaneResult(status="DISABLED")
    config = getattr(policy, "yours_ip_hygiene", None)
    if config is not None and not config.enabled:
        return YoursLaneResult(status="DISABLED")
    sbom_paths = tuple(getattr(args, "sbom", ()) or ())
    try:
        return run_yours_lane(root=".", policy=policy, sbom_paths=sbom_paths)
    except (OSError, ValueError):
        return YoursLaneResult(status="COMPLETED")


def _egress_target(safe_result: SafeLaneResult | None) -> str:
    if safe_result is None or safe_result.llm_calls_made == 0:
        return "none"
    provider = (os.environ.get("FIRMSAFE_LLM_PROVIDER") or "").strip().lower()
    aliases = {"mistral": "mistral_eu", "openai_compatible": "openai_compat"}
    provider = aliases.get(provider, provider)
    if provider in {
        "openai",
        "mistral_eu",
        "anthropic",
        "azure_openai",
        "bedrock",
        "vertex",
        "openai_compat",
    }:
        return f"customer_{provider}"
    return "customer_model_endpoint"


def _ledger_settings(
    args: argparse.Namespace,
) -> tuple[str, str] | None:
    """Return (endpoint, token) only when the opt-in ledger push is enabled."""
    if not bool(getattr(args, "push_receipt", False)):
        return None
    raw_endpoint = getattr(args, "endpoint", None) or ledger_endpoint_from_env()
    if not raw_endpoint:
        raise PolicyConfigError("--endpoint is required with --push-receipt")
    endpoint = normalize_endpoint(raw_endpoint)
    token = read_ledger_token()
    return endpoint, token


def _send_receipt(path: str, settings: tuple[str, str]) -> int:
    endpoint, token = settings
    try:
        return push_verified_receipt(path, endpoint, token=token)
    except ApiBudgetError as error:
        print(f"[FIRMSAFE-API] {error}", file=sys.stderr, flush=True)
        return EXIT_API_BUDGET
    except PolicyConfigError as error:
        return _fail_config(str(error))


def _cmd_init_policy(args: argparse.Namespace) -> int:
    target = Path(args.output)
    if target.exists() and not args.force:
        return _fail_config(f"{args.output} already exists; use --force to overwrite it")
    try:
        target.write_text(INIT_POLICY_TEMPLATE, encoding="utf-8")
    except OSError as error:
        return _fail_config(f"cannot write {args.output}: {error.strerror or error}")
    print(f"[FIRMSAFE-INIT] wrote {args.output}; edit critical_paths", file=sys.stderr, flush=True)
    return EXIT_OK


def _load_policy(path: str, heuristic: bool) -> tuple[CognitivePolicy | None, int | None]:
    """Load the policy. With --heuristic-critical-paths, a missing or invalid policy falls back."""
    try:
        return load_policy(path), None
    except PolicyConfigError as error:
        if not heuristic:
            return None, _fail_config(f"policy {path} could not be used: {error}")
        print(
            f"[FIRMSAFE-CONFIG] policy {path} could not be used ({error}); "
            "scanning with built-in patterns because --heuristic-critical-paths is set",
            file=sys.stderr,
            flush=True,
        )
        return None, None


def _cmd_scan(args: argparse.Namespace) -> int:
    policy, failure = _load_policy(args.policy, args.heuristic_critical_paths)
    if failure is not None:
        return failure
    if policy is None:
        policy = heuristic_policy()

    if args.days is not None:
        updates: dict[str, object] = {"window_days": args.days}
        if policy.oversight is not None:
            updates["oversight"] = dataclasses.replace(policy.oversight, window_days=args.days)
        policy = dataclasses.replace(policy, **updates)
    try:
        mode = _effective_mode(args, policy)
        ledger_settings = _ledger_settings(args)
    except PolicyConfigError as error:
        return _fail_config(str(error))

    env_repo = "CI_PROJECT_PATH" if args.provider == "gitlab" else "GITHUB_REPOSITORY"
    repo = args.repo or os.environ.get(env_repo)
    if not repo:
        return _fail_config(f"--repo is required when {env_repo} is not set")

    try:
        if args.provider == "gitlab":
            client = GitLabClient(max_api_requests=args.max_api_requests)
        else:
            client = GitHubClient(max_api_requests=args.max_api_requests)
    except PolicyConfigError as error:
        return _fail_config(str(error))
    try:
        result = client.scan(repo, policy, warn=_warn, checkpoint_file=args.checkpoint_file)
    except PolicyConfigError as error:
        return _fail_config(str(error))
    except ApiBudgetError as error:
        print(f"[FIRMSAFE-API] {error}", file=sys.stderr, flush=True)
        return EXIT_API_BUDGET

    # The effective policy, widened by no-setup discovery in heuristic mode.
    reports = compute_module_reports(
        result.records, result.policy, result.metrics_cutoff, result.privacy_cutoff
    )
    if _use_v2_schema(args, policy, mode):
        oversight_enabled = bool(
            "oversight" in policy.lanes
            and (policy.oversight is None or policy.oversight.enabled)
        )
        summary = build_summary_v2(
            result,
            reports if oversight_enabled else (),
            mode=mode,
            provider=args.provider,
            run_type="scan",
            policy_sha256=_policy_sha256(args, policy),
            safe_result=None,
            yours_result=_yours_result(args, policy, policy.lanes),
            egress_target="none",
            oversight_status="COMPLETED" if oversight_enabled else "DISABLED",
        )
    else:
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

    if ledger_settings is not None:
        push_code = _send_receipt(args.out_json, ledger_settings)
        if push_code != EXIT_OK:
            return push_code

    if args.fail_on_high_risk and any(r.risk_flag == "HIGH_REVIEW_COMPRESSION" for r in reports):
        return EXIT_HIGH_RISK
    return EXIT_OK


def _parse_lanes(value: str) -> tuple[str, ...]:
    if not isinstance(value, str):
        raise PolicyConfigError("--lanes must be a comma-separated list of lane names")
    lanes = tuple(part.strip() for part in value.split(",") if part.strip())
    if not lanes:
        raise PolicyConfigError("--lanes must name at least one lane")
    for lane in lanes:
        if lane not in LANES:
            raise PolicyConfigError("--lanes contains an unsupported lane")
    return lanes


def _safe_lane_active(policy: CognitivePolicy, lanes: tuple[str, ...]) -> bool:
    if "safe" not in lanes:
        return False
    config = getattr(policy, "safe_compliance", None)
    if policy.schema_version == "0.2.0" and config is not None and not config.enabled:
        return False
    return True


def _read_local_diff(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value.startswith("-")
        and not Path(value).is_file()
        or any(char in value for char in ("\r", "\n", "\x00"))
    ):
        raise PolicyConfigError("--local-diff must be a file path or a git diff range")
    target = Path(value)
    if target.is_file():
        try:
            with target.open("rb") as handle:
                raw = handle.read(MAX_LOCAL_DIFF_BYTES + 1)
        except OSError:
            raise PolicyConfigError("local diff file could not be read") from None
        if len(raw) > MAX_LOCAL_DIFF_BYTES:
            raise PolicyConfigError("local diff file is too large")
        return raw.decode("utf-8", errors="replace")
    try:
        completed = subprocess.run(
            ["git", "diff", "--no-color", "--find-renames", "--", value],
            capture_output=True,
            timeout=GIT_DIFF_TIMEOUT_SEC,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise PolicyConfigError("local diff could not be read") from None
    except (OSError, subprocess.SubprocessError):
        raise PolicyConfigError("local diff could not be read") from None
    if completed.returncode != 0:
        raise PolicyConfigError("local diff could not be read")
    raw = completed.stdout
    if not raw.strip() and value:
        # In git diff, ``--`` before an argument makes it a pathspec. Retry a
        # revision range with the option terminator placed after it.
        try:
            retry = subprocess.run(
                ["git", "diff", "--no-color", "--find-renames", "--end-of-options", value, "--"],
                capture_output=True,
                timeout=GIT_DIFF_TIMEOUT_SEC,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise PolicyConfigError("local diff could not be read") from None
        except (OSError, subprocess.SubprocessError):
            raise PolicyConfigError("local diff could not be read") from None
        if retry.returncode == 0 and retry.stdout.strip():
            raw = retry.stdout
    if len(raw) > MAX_LOCAL_DIFF_BYTES:
        raise PolicyConfigError("local diff is too large")
    return raw.decode("utf-8", errors="replace")


def _safe_result(
    file_diffs: tuple,
    policy: CognitivePolicy,
    lanes: tuple[str, ...],
) -> tuple[SafeLaneResult | None, object | None, int | None]:
    if not _safe_lane_active(policy, lanes):
        return None, None, None
    try:
        llm_provider = build_provider_from_env()
    except PolicyConfigError as error:
        return None, None, _fail_config(str(error))
    try:
        result = run_safe_lane(file_diffs, policy, provider=llm_provider)
    except PolicyConfigError as error:
        return None, None, _fail_config(str(error))
    except ApiBudgetError as error:
        print(f"[FIRMSAFE-API] {error}", file=sys.stderr, flush=True)
        return None, None, EXIT_API_BUDGET
    return result, llm_provider, None


def _blocking_hit(policy: CognitivePolicy, safe_result: SafeLaneResult | None) -> bool:
    if safe_result is None:
        return False
    config = getattr(policy, "safe_compliance", None)
    threshold = getattr(config, "block_on_severity", "none")
    if threshold == "critical":
        return any(finding.severity == "CRITICAL" for finding in safe_result.findings)
    if threshold == "high":
        return any(finding.severity in ("CRITICAL", "HIGH") for finding in safe_result.findings)
    return False


def _write_check_outputs(
    args: argparse.Namespace,
    policy: CognitivePolicy,
    requests_used: int,
    safe_result: SafeLaneResult | None,
    *,
    provider_name: str = "github",
    provider_obj: object | None = None,
    pr_number: int | None = None,
    lanes: tuple[str, ...] | None = None,
    run_type: str = "pr_check",
    mode: str = "internal",
    ledger_settings: tuple[str, str] | None = None,
) -> int:
    now = datetime.now(timezone.utc)
    metrics_cutoff = now - timedelta(days=policy.window_days)
    privacy_cutoff = now - timedelta(days=policy.contributor_window_days)
    result = ScanResult(
        records=(),
        total_merged_prs_analyzed=0,
        bots_and_excluded_prs_skipped=0,
        critical_path_merged_prs=0,
        scanned_at=now,
        metrics_cutoff=metrics_cutoff,
        privacy_cutoff=privacy_cutoff,
        requests_used=requests_used,
        policy=policy,
    )
    reports = compute_module_reports(
        result.records, result.policy, result.metrics_cutoff, result.privacy_cutoff
    )
    if _use_v2_schema(args, policy, mode):
        selected = lanes if lanes is not None else policy.lanes
        oversight_enabled = bool(
            "oversight" in selected
            and (policy.oversight is None or policy.oversight.enabled)
        )
        summary = build_summary_v2(
            result,
            reports if oversight_enabled else (),
            mode=mode,
            provider=provider_name,
            run_type=run_type,
            policy_sha256=_policy_sha256(args, policy),
            safe_result=safe_result,
            yours_result=_yours_result(args, policy, selected),
            egress_target=_egress_target(safe_result),
            oversight_status="COMPLETED" if oversight_enabled else "DISABLED",
        )
    else:
        summary = build_summary(result, reports)
    try:
        write_json(args.out_json, summary)
    except OSError as error:
        return _fail_config(f"cannot write {args.out_json}: {error.strerror or error}")
    verified = verify_file(args.out_json, keep_on_fail=False)
    if verified != EXIT_OK:
        return verified
    try:
        write_markdown(args.out_md, summary, safe_result)
    except OSError as error:
        return _fail_config(f"cannot write {args.out_md}: {error.strerror or error}")
    sarif_path = getattr(args, "sarif", None)
    if sarif_path:
        try:
            write_sarif(sarif_path, summary)
        except OSError as error:
            return _fail_config(f"cannot write {sarif_path}: {error.strerror or error}")

    if getattr(args, "post_comments", False) and provider_obj is not None and pr_number is not None:
        try:
            provider_obj.upsert_summary_comment(
                pr_number,
                "<!-- firmsafe:summary -->",
                render_summary_comment(summary),
            )
            if summary.get("schema_version") == "0.2.0":
                for finding in summary["lanes"]["safe_compliance"].get("findings", []):
                    provider_obj.upsert_inline_comment(
                        pr_number,
                        str(finding["file_path"]),
                        int(finding["line_number"]),
                        f"<!-- firmsafe:finding:{finding['finding_id']} -->",
                        render_inline_comment(finding, "safe"),
                    )
        except ApiBudgetError as error:
            print(f"[FIRMSAFE-API] {error}", file=sys.stderr, flush=True)
            return EXIT_API_BUDGET
        except PolicyConfigError as error:
            return _fail_config(str(error))

    if ledger_settings is not None:
        push_code = _send_receipt(args.out_json, ledger_settings)
        if push_code != EXIT_OK:
            return push_code

    if _blocking_hit(policy, safe_result):
        return EXIT_HIGH_RISK
    return EXIT_OK


def _cmd_check_pr(args: argparse.Namespace) -> int:
    policy, failure = _load_policy(args.policy, args.heuristic_critical_paths)
    if failure is not None:
        return failure
    if policy is None:
        policy = heuristic_policy()
    if args.days is not None:
        updates: dict[str, object] = {"window_days": args.days}
        if policy.oversight is not None:
            updates["oversight"] = dataclasses.replace(policy.oversight, window_days=args.days)
        policy = dataclasses.replace(policy, **updates)
    try:
        lanes = _parse_lanes(args.lanes)
        mode = _effective_mode(args, policy)
        ledger_settings = _ledger_settings(args)
    except PolicyConfigError as error:
        return _fail_config(str(error))

    if args.local_diff is not None:
        try:
            diff_text = _read_local_diff(args.local_diff)
        except PolicyConfigError as error:
            return _fail_config(str(error))
        file_diffs = parse_diff(diff_text)
        safe_result, _provider, failure = _safe_result(file_diffs, policy, lanes)
        if failure is not None:
            return failure
        return _write_check_outputs(
            args,
            policy,
            0,
            safe_result,
            provider_name=args.provider,
            provider_obj=None,
            pr_number=None,
            lanes=lanes,
            run_type="local_diff",
            mode=mode,
            ledger_settings=ledger_settings,
        )

    if args.pr is None:
        return _fail_config("--pr is required unless --local-diff is used")
    env_repo = "CI_PROJECT_PATH" if args.provider == "gitlab" else "GITHUB_REPOSITORY"
    repo = args.repo or os.environ.get(env_repo)
    if not repo:
        return _fail_config(f"--repo is required when {env_repo} is not set")

    safe_active = _safe_lane_active(policy, lanes)
    llm_provider = None
    if safe_active:
        try:
            llm_provider = build_provider_from_env()
        except PolicyConfigError as error:
            return _fail_config(str(error))
    try:
        if args.provider == "gitlab":
            provider = GitLabProvider(repo, policy=policy, max_api_requests=args.max_api_requests)
        else:
            provider = GitHubProvider(repo, policy=policy, max_api_requests=args.max_api_requests)
        single = provider.get_single_pr(
            args.pr, include_patches=bool(safe_active and llm_provider is not None)
        )
    except PolicyConfigError as error:
        return _fail_config(str(error))
    except ApiBudgetError as error:
        print(f"[FIRMSAFE-API] {error}", file=sys.stderr, flush=True)
        return EXIT_API_BUDGET

    safe_result = None
    if safe_active:
        file_diffs = []
        for changed in single.changed_files:
            if not isinstance(changed.patch, str):
                continue
            try:
                file_diffs.append(
                    parse_file_patch(
                        changed.patch,
                        old_path=changed.path,
                        new_path=changed.path,
                        status=changed.status,
                    )
                )
            except (TypeError, ValueError):
                continue
        try:
            safe_result = run_safe_lane(tuple(file_diffs), policy, provider=llm_provider)
        except PolicyConfigError as error:
            return _fail_config(str(error))
        except ApiBudgetError as error:
            print(f"[FIRMSAFE-API] {error}", file=sys.stderr, flush=True)
            return EXIT_API_BUDGET
    return _write_check_outputs(
        args,
        policy,
        provider.client.requests_used,
        safe_result,
        provider_name=args.provider,
        provider_obj=provider,
        pr_number=args.pr,
        lanes=lanes,
        run_type="pr_check",
        mode=mode,
        ledger_settings=ledger_settings,
    )


def _cmd_verify_export(args: argparse.Namespace) -> int:
    return verify_file(args.path, keep_on_fail=args.keep_on_fail)


def _cmd_sync(args: argparse.Namespace) -> int:
    if not bool(getattr(args, "push_receipt", False)):
        return _fail_config("--push-receipt is required to send a receipt")
    raw_endpoint = getattr(args, "endpoint", None) or ledger_endpoint_from_env()
    if not raw_endpoint:
        return _fail_config("--endpoint is required to send a receipt")
    try:
        endpoint = normalize_endpoint(raw_endpoint)
        token = read_ledger_token()
    except PolicyConfigError as error:
        return _fail_config(str(error))
    return _send_receipt(args.path, (endpoint, token))


def _sanitize_viewer_title(value: str | None) -> str | None:
    """Return a plain-text title of at most 120 characters."""
    if value is None:
        return None
    replaced = "".join(
        " " if ord(char) < 32 or ord(char) == 127 else char for char in value
    )
    cleaned = " ".join(replaced.split())
    if not cleaned:
        return None
    return truncate_title(cleaned)


def _latest_receipt_modules_all_suppressed(bundle: dict) -> bool:
    receipts = bundle.get("receipts")
    if not isinstance(receipts, list) or not receipts:
        return False
    normalized = receipts[-1].get("normalized")
    if not isinstance(normalized, dict):
        return False
    lanes = normalized.get("lanes")
    if not isinstance(lanes, dict):
        return False
    oversight = lanes.get("oversight")
    if not isinstance(oversight, dict):
        return False
    modules = oversight.get("critical_path_modules")
    if not isinstance(modules, list) or not modules:
        return False
    suppressed = {"SUPPRESSED_K_ANONYMITY", "SUPPRESSED_LOW_SAMPLE"}
    return all(isinstance(module, dict) and module.get("status") in suppressed for module in modules)


def _should_open_browser() -> bool:
    value = os.environ.get("CI")
    if value is None:
        return True
    return value.strip().lower() in ("", "0", "false", "no", "off")


def _cmd_render(args: argparse.Namespace) -> int:
    inputs = list(getattr(args, "inputs", None) or [])
    demo_preset = getattr(args, "demo", None)
    empty_shell = bool(getattr(args, "empty_shell", False))
    if demo_preset is not None and empty_shell:
        return _fail_config("--demo and --empty-shell cannot be used together")
    if (demo_preset is not None or empty_shell) and inputs:
        return _fail_config("receipt paths cannot be combined with --demo or --empty-shell")
    if demo_preset is None and not empty_shell and not inputs:
        return _fail_config("provide receipt files or directories, --demo or --empty-shell")

    title = _sanitize_viewer_title(getattr(args, "title", None))
    show_overlay = not bool(getattr(args, "no_benchmark_overlay", False))
    try:
        if demo_preset is not None:
            bundle = build_demo_bundle(
                demo_preset,
                report_title=title,
                show_benchmark_overlay=show_overlay,
            )
        elif empty_shell:
            bundle = build_empty_shell_bundle(
                "fintech",
                report_title=title,
                show_benchmark_overlay=show_overlay,
            )
        else:
            bundle = load_bundle(
                inputs,
                report_title=title,
                show_benchmark_overlay=show_overlay,
            )
        render_dashboard(bundle, output=args.output)
    except ViewerVerificationError as error:
        if error.rule == RULE_JSON_PARSE:
            return _fail_config(
                f"receipt is not valid JSON (rule={error.rule} path={error.path})"
            )
        print(
            f"[FIRMSAFE-VERIFY-FAIL] rule={error.rule} path={error.path}",
            file=sys.stderr,
            flush=True,
        )
        return EXIT_VERIFY_FAIL
    except (ViewerLoadError, ViewerRenderError) as error:
        return _fail_config(str(error))
    except ValueError:
        return _fail_config("invalid viewer render input")

    if _latest_receipt_modules_all_suppressed(bundle):
        print(
            "[FIRMSAFE-VIEWER] notice: every module in the latest receipt is suppressed; "
            "no module metrics are shown",
            file=sys.stderr,
            flush=True,
        )
    if (
        bool(getattr(args, "open_browser", False))
        and str(args.output) != "-"
        and _should_open_browser()
    ):
        try:
            webbrowser.open(Path(args.output).resolve().as_uri())
        except (OSError, webbrowser.Error):
            pass
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "handler", None) is None:
        parser.print_usage(sys.stderr)
        parser.exit(
            EXIT_CONFIG_ERROR,
            "firmsafe: error: a command is required (init-policy, scan, check-pr, verify-export, sync or render)\n",
        )
    handler = args.handler
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
