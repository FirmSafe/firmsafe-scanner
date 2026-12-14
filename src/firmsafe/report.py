"""JSON and Markdown reporters (SPEC.md 4.9).

The summary holds aggregate numbers and directory paths only. The Markdown
report escapes every dynamic value so a repository folder name cannot break
a table or inject markup.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from firmsafe.ingest_github import ScanResult
from firmsafe.models import (
    BASIS_BRANCH_RULE,
    BASIS_CODEOWNERS,
    BASIS_COGNITIVE_MD,
    BASIS_FILE_TREE,
    BASIS_KEYWORD,
    ModuleReport,
)

SCHEMA_VERSION = "0.1.0"

DISCLOSURE = (
    "GitHub login strings and commit hashes were processed transiently in volatile memory "
    "using a per-run random 256-bit HMAC key discarded at exit. Zero personal data or source "
    "code diffs are persisted in this artifact; metrics are suppressed wherever fewer than 3 "
    "distinct human contributors (180d) or fewer than 3 large Tier-2 PRs (`window_days`) exist, "
    "supporting EU Works-Council (`BetrVG § 87(1)(6)`) co-determination requirements."
)

SOC2_ACTIVE_COLUMN = "Active 2017/2022 AICPA SOC 2 (CC8.1 Change Management)"
SOC2_PROPOSED_COLUMN = (
    "AICPA Proposed 2027 TSC Exposure Draft (Released Oct 28, 2026 — Subject to Final Approval: "
    "CC7.1–CC7.3 Change Management & CC8.1 Third-Party/AI Component Risk)"
)

# Plain words for each `basis` value, shown next to the module path in the report.
BASIS_LABELS: dict[str, str] = {
    BASIS_COGNITIVE_MD: "COGNITIVE.md",
    BASIS_CODEOWNERS: "CODEOWNERS",
    BASIS_BRANCH_RULE: "Branch rule",
    BASIS_FILE_TREE: "File tree",
    BASIS_KEYWORD: "Folder keyword",
}

BASIS_EXPLANATIONS: tuple[tuple[str, str], ...] = (
    (
        BASIS_COGNITIVE_MD,
        "The reviewed COGNITIVE.md policy of the repository lists this path as Tier 2. This is "
        "the most reliable basis, because a person chose the path.",
    ),
    (
        BASIS_CODEOWNERS,
        "The CODEOWNERS file of the repository names this path and assigns owners to it. The owners "
        "are not read, stored or shown.",
    ),
    (
        BASIS_BRANCH_RULE,
        "A branch rule of the repository restricts commits to this path.",
    ),
    (
        BASIS_FILE_TREE,
        "The file tree shows this folder holding CI workflows, Kubernetes or Helm manifests, versioned "
        "migration files, or a single Dockerfile, Compose or Terraform file. Nothing was read from file "
        "contents.",
    ),
    (
        BASIS_KEYWORD,
        "The folder name contains a word such as auth, billing or payment. This is the least "
        "reliable basis: treat it as a prompt to review the path, not as a finding.",
    ),
)

RISK_LABELS: dict[str, str] = {
    "HIGH_REVIEW_COMPRESSION": "High review compression",
    "MODERATE_REVIEW_COMPRESSION": "Moderate review compression",
    "HEALTHY_OVERSIGHT": "Healthy oversight",
}

STATUS_SENTENCES: dict[str, str] = {
    "SUPPRESSED_K_ANONYMITY": (
        "Suppressed: fewer than {k} distinct people contributed to it in the {window}-day contributor window."
    ),
    "SUPPRESSED_LOW_SAMPLE": (
        "Suppressed: fewer than {n} large Tier 2 pull requests touched it in the {days}-day scan window."
    ),
}


def escape_md_cell(value: str) -> str:
    """Escape a value for a Markdown table cell (SPEC.md 4.9)."""
    text = str(value).replace("\r", "").replace("\n", "")
    text = text.replace("\\", "\\\\")
    text = text.replace("|", "\\|")
    text = text.replace("`", "`\\`")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return text


def build_summary(
    result: ScanResult,
    reports: Iterable[ModuleReport],
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Assemble the export structure of schemas/firmsafe-summary.schema.json."""
    policy = result.policy
    moment = generated_at or datetime.now(timezone.utc)
    modules: list[dict[str, Any]] = []
    for report in sorted(reports, key=lambda item: item.module_path):
        entry: dict[str, Any] = {
            "module_path": report.module_path,
            "status": report.status,
            "basis": report.basis,
        }
        if report.status == "REPORTED":
            for name in (
                "large_tier2_pr_count",
                "folded_duplicate_pr_count",
                "zero_comment_approval_rate",
                "fast_uncommented_approval_rate",
                "post_first_review_commit_ratio",
                "risk_flag",
            ):
                entry[name] = getattr(report, name)
            # Required by the schema: null when no pull request had a measurable approval latency.
            entry["median_last_push_to_approval_min"] = report.median_last_push_to_approval_min
        modules.append(entry)
    contributor_window = (result.scanned_at - result.privacy_cutoff).days
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "window_days": policy.window_days,
        "policy_mode": policy.policy_mode,
        "privacy_policy": {
            "min_contributors_k": policy.privacy.min_distinct_contributors_k,
            "min_large_prs_n": policy.privacy.min_large_prs_n,
            "contributor_window_days": contributor_window,
        },
        "repo_overview": dict(result.repo_overview),
        "tier_2_modules": modules,
    }


def write_json(path: str | Path, summary: dict[str, Any]) -> None:
    """Write the summary as UTF-8 JSON with a trailing newline."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(summary, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _rate(value: float | None) -> str:
    return "—" if value is None else _pct(value)


def render_markdown(summary: dict[str, Any]) -> str:
    """Render firmsafe-report.md from a verified summary."""
    modules = summary["tier_2_modules"]
    overview = summary["repo_overview"]
    privacy = summary["privacy_policy"]
    days = summary["window_days"]
    reported = [m for m in modules if m["status"] == "REPORTED"]
    suppressed = [m for m in modules if m["status"] != "REPORTED"]
    high = [m for m in reported if m["risk_flag"] == "HIGH_REVIEW_COMPRESSION"]

    lines: list[str] = ["# FirmSafe review-depth report", "", "## Run details and privacy notice", ""]
    mode = (
        "explicit (the COGNITIVE.md policy of the repository)"
        if summary["policy_mode"] == "explicit"
        else "heuristic (no policy file; paths found from what the repository declares, its file tree and folder keywords)"
    )
    lines += [
        "| Item | Value |",
        "| --- | --- |",
        f"| Generated (UTC) | {escape_md_cell(summary['generated_at_utc'])} |",
        f"| Scan window | {int(days)} day{'s' if int(days) != 1 else ''} |",
        f"| Policy mode | {escape_md_cell(mode)} |",
        f"| Merged pull requests analyzed | {int(overview['total_merged_prs_analyzed'])} |",
        f"| Skipped (written by bots, or only ignored files) | {int(overview['bots_and_excluded_prs_skipped'])} |",
        f"| Tier 2 pull requests | {int(overview['tier_2_merged_prs'])} ({_pct(float(overview['tier_2_pr_share_pct']) / 100)}) |",
        f"| Modules found | {len(modules)} ({len(reported)} reported, {len(suppressed)} suppressed) |",
        "",
        DISCLOSURE,
        "",
        (
            f"This run applied the thresholds k = {int(privacy['min_contributors_k'])} distinct contributors "
            f"over {int(privacy['contributor_window_days'])} days and N = {int(privacy['min_large_prs_n'])} large "
            f"Tier 2 pull requests over the {int(days)}-day scan window."
        ),
        "",
        "**What the Found by column means.** Each module names the signal that found it:",
        "",
    ]
    for basis, explanation in BASIS_EXPLANATIONS:
        lines.append(f"- **{BASIS_LABELS[basis]}**: {escape_md_cell(explanation)}")
    lines += [
        "",
        "When more than one signal finds the same module, the most reliable one is shown, in the order "
        "of the list above.",
        "",
        "## Tier 2 module review depth",
        "",
    ]
    if not modules:
        lines += ["No Tier 2 module was touched by a merged pull request in the scan window.", ""]
    else:
        lines += [
            "| Module | Found by | Status | Large Tier 2 PRs | Copied PRs folded | Zero-comment approvals | Fast uncommented approvals | Median minutes from last change to approval | Commits after first review | Risk |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for module in modules:
            name = escape_md_cell(module["module_path"])
            found = escape_md_cell(BASIS_LABELS.get(module["basis"], module["basis"]))
            if module["status"] == "REPORTED":
                lines.append(
                    "| {name} | {found} | Reported | {count} | {folded} | {zero} | {fast} | {median} | {post} | {risk} |".format(
                        name=name,
                        found=found,
                        count=int(module["large_tier2_pr_count"]),
                        folded=int(module["folded_duplicate_pr_count"]),
                        zero=_rate(module["zero_comment_approval_rate"]),
                        fast=_rate(module["fast_uncommented_approval_rate"]),
                        median=(
                            "none"
                            if module["median_last_push_to_approval_min"] is None
                            else f"{float(module['median_last_push_to_approval_min']):.1f}"
                        ),
                        post=_rate(module["post_first_review_commit_ratio"]),
                        risk=escape_md_cell(RISK_LABELS.get(module["risk_flag"], module["risk_flag"])),
                    )
                )
            else:
                reason = STATUS_SENTENCES[module["status"]].format(
                    k=int(privacy["min_contributors_k"]),
                    n=int(privacy["min_large_prs_n"]),
                    window=int(privacy["contributor_window_days"]),
                    days=int(days),
                )
                lines.append(
                    f"| {name} | {found} | {escape_md_cell(reason)} No numbers are shown for this module. |"
                    " — | — | — | — | — | — | — |"
                )
        lines += [
            "",
            "A large Tier 2 pull request adds or changes code and is not deletion-dominated: it has more than one added line per "
            "100 deleted lines in the module. Copies of one change count once, and the table keeps the review evidence of the "
            "earliest pull request opened for that change. Copied PRs folded is the number removed from the sample by this rule. "
            "A zero-comment approval is an approval by a person other than the author, with no comment, "
            "change request or substantive review and no pairing signal. A fast uncommented approval came "
            "within the configured minutes after the last change was ready for review. Rates are shares of "
            "the module's large Tier 2 pull requests.",
            "",
        ]
    lines += [
        "## SOC 2 governance crosswalk",
        "",
        "The table maps this report's outputs to two versions of the AICPA Trust Services Criteria. It "
        "supports conversations with auditors; running firmsafe does not make an organization compliant "
        "with SOC 2 or any other framework.",
        "",
        f"| Output | {SOC2_ACTIVE_COLUMN} | {SOC2_PROPOSED_COLUMN} |",
        "| --- | --- | --- |",
        "| Tier 2 module review-depth metrics | CC8.1: evidence that changes to the critical paths a repository names are reviewed before merge. | CC7.1–CC7.3: change management for internally developed software, including whether changes were reviewed before deployment. |",
        "| Declared, file-tree and keyword bases (`Found by`) | CC8.1: shows which changes to critical paths a repository declared (CODEOWNERS, branch rules) and which were inferred. | CC7.1–CC7.3: separates declared critical paths from inferred ones when assessing change control coverage. |",
        "| Suppressed modules | CC8.1: shows that evidence is withheld where it could identify one or two people, without hiding that the path was touched. | CC8.1: documents a privacy control over evidence about internally developed software. |",
        "| Verification receipt (`[FIRMSAFE-VERIFY-PASS]` with SHA-256) | CC8.1: gives an auditor a checksum of the exact export that was reviewed. | CC7.1–CC7.3 and CC8.1: binds the evidence to a specific, unmodified artifact. |",
        "| Operational next step (pairing drill for high-risk modules) | CC8.1: a remediation activity for changes to critical code that received shallow review. | CC7.1–CC7.3: a corrective action within change management. |",
        "",
        "The proposed 2027 criteria are not final. The AICPA asked for comments through January 15, 2027, "
        "and the numbering and wording may change.",
        "",
        "## Next step",
        "",
    ]
    if high:
        lines.append(
            "The following modules are flagged `HIGH_REVIEW_COMPRESSION`. For each one, run a 30-minute "
            "voluntary pair **AI-Outage Blackout Drill** with the team that owns the module: pair on a small "
            "real change to the module without any AI assistance, and log only the gaps this exposes in the "
            "runbooks and review checklists. Log no names and no performance ratings."
        )
        lines.append("")
        for module in high:
            lines.append(f"- {escape_md_cell(module['module_path'])}")
    else:
        lines.append(
            "No module is flagged `HIGH_REVIEW_COMPRESSION`, so no drill is required from this report. "
            "Suppressed modules have no risk flag: see the table for why their numbers are withheld."
        )
    lines.append("")
    return "\n".join(lines)


def write_markdown(path: str | Path, summary: dict[str, Any]) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(render_markdown(summary), encoding="utf-8")
