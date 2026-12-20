"""JSON and Markdown reporters (SPEC.md 4.9).

The summary holds aggregate numbers and directory paths only. The Markdown
report escapes every dynamic value so a repository folder name cannot break
a table or inject markup.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from firmsafe.ingest_github import ScanResult
from firmsafe.metrics import (
    compute_diligence_continuity,
    compute_drift_delta,
    compute_module_concentration,
    compute_module_reports,
)
from firmsafe.models import (
    BASIS_BRANCH_RULE,
    BASIS_CODEOWNERS,
    BASIS_COGNITIVE_MD,
    BASIS_FILE_TREE,
    BASIS_KEYWORD,
    ModuleReport,
    SafeLaneResult,
    YoursLaneResult,
)

SCHEMA_VERSION = "0.1.0"
SCHEMA_VERSION_V2 = "0.2.0"
SCANNER_VERSION = "0.2.0"
SCANNER_VERSION_V2 = SCANNER_VERSION

DISCLOSURE = (
    "GitHub login strings and commit hashes were processed transiently in volatile memory "
    "using a per-run random 256-bit HMAC key discarded at exit. Zero personal data or source "
    "code diffs are persisted in this artifact; metrics are suppressed wherever fewer than 3 "
    "distinct human contributors (180d) or fewer than 3 large critical code path PRs (`window_days`) exist, "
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
        "The reviewed COGNITIVE.md policy of the repository lists this path as a critical code path. This is "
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
        "Suppressed: fewer than {n} large critical code path pull requests touched it in the {days}-day scan window."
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
                "large_critical_path_pr_count",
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
        "critical_path_modules": modules,
    }


def write_json(path: str | Path, summary: dict[str, Any]) -> None:
    """Write the summary as UTF-8 JSON with a trailing newline."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(summary, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def _default_policy_sha256(policy: Any) -> str:
    from firmsafe.vcs.checkpoint import policy_fingerprint

    return policy_fingerprint(policy)


def build_summary_v2(
    result: ScanResult,
    reports: Iterable[ModuleReport],
    *,
    previous_reports: Iterable[ModuleReport] | None = None,
    mode: str = "internal",
    provider: str = "github",
    run_type: str = "scan",
    policy_sha256: str | None = None,
    safe_result: SafeLaneResult | None = None,
    yours_result: YoursLaneResult | None = None,
    egress_target: str = "none",
    generated_at: datetime | None = None,
    continuity: dict[str, Any] | None = None,
    oversight_status: str = "COMPLETED",
) -> dict[str, Any]:
    """Assemble a schema 0.2.0 export with its three lanes and diligence boundary."""
    policy = result.policy
    moment = generated_at or datetime.now(timezone.utc)
    report_list = sorted(reports, key=lambda item: item.module_path)
    compare_previous = bool(
        policy.oversight is not None
        and policy.oversight.enabled
        and policy.oversight.compare_previous_window
    )
    previous_by_module: dict[str, ModuleReport] = {}
    if compare_previous:
        if previous_reports is None:
            previous_cutoff = result.metrics_cutoff - timedelta(days=policy.window_days)
            previous_reports = compute_module_reports(
                result.records,
                policy,
                previous_cutoff,
                min(result.privacy_cutoff, previous_cutoff),
                metrics_end=result.metrics_cutoff,
            )
        previous_by_module = {item.module_path: item for item in previous_reports}

    concentration = compute_module_concentration(result.records, policy, result.privacy_cutoff)
    modules: list[dict[str, Any]] = []
    for report in report_list:
        entry: dict[str, Any] = {
            "module_path": report.module_path,
            "status": report.status,
            "basis": report.basis,
        }
        if report.status == "REPORTED":
            for name in (
                "large_critical_path_pr_count",
                "folded_duplicate_pr_count",
                "zero_comment_approval_rate",
                "fast_uncommented_approval_rate",
                "post_first_review_commit_ratio",
                "risk_flag",
            ):
                entry[name] = getattr(report, name)
            entry["median_last_push_to_approval_min"] = report.median_last_push_to_approval_min
            entry["drift_delta"] = (
                compute_drift_delta(report, previous_by_module.get(report.module_path))
                if compare_previous
                else None
            )
            info = concentration.get(report.module_path)
            entry["concentration_risk"] = (
                info["concentration_risk"] if isinstance(info, dict) else "HEALTHY"
            )
        modules.append(entry)

    if mode == "diligence":
        if continuity is None:
            continuity = compute_diligence_continuity(
                result.records, policy, result.privacy_cutoff
            )
    else:
        continuity = None

    privacy = policy.privacy
    contributor_days = max(privacy.contributor_window_days, policy.window_days)
    frameworks: list[str] = []
    for item in getattr(getattr(policy, "org_profile", None), "frameworks", ()) or ():
        if item not in frameworks:
            frameworks.append(item)
    return {
        "schema_version": SCHEMA_VERSION_V2,
        "generated_at_utc": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scanner_version": SCANNER_VERSION_V2,
        "vcs_provider": provider,
        "run_type": run_type,
        "mode": mode,
        "policy_mode": "cognitive_md" if policy.policy_mode == "explicit" else "heuristic",
        "policy_sha256": policy_sha256 or _default_policy_sha256(policy),
        "frameworks_active": frameworks,
        "privacy_policy": {
            "source_code_persisted": False,
            "llm_egress_target": egress_target or "none",
            "min_contributors_k": privacy.min_distinct_contributors_k,
            "min_large_prs_n": privacy.min_large_prs_n,
            "contributor_window_days": contributor_days,
        },
        "lanes": {
            "safe_compliance": (
                safe_result.to_receipt()
                if safe_result is not None
                else SafeLaneResult(status="DISABLED").to_receipt()
            ),
            "yours_ip_hygiene": (
                yours_result.to_receipt()
                if yours_result is not None
                else YoursLaneResult(status="DISABLED").to_receipt()
            ),
            "oversight": {
                "status": oversight_status,
                "window_days": policy.window_days,
                "repo_overview": dict(result.repo_overview),
                "critical_path_modules": modules,
                "diligence_continuity": continuity,
            },
        },
    }


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _rate(value: float | None) -> str:
    return "—" if value is None else _pct(value)


def _render_safe_section(safe_result: SafeLaneResult) -> list[str]:
    lines = [
        "## Compliance drift signals (safe lane)",
        "",
        f"Status: {escape_md_cell(safe_result.status)}. "
        f"Files triaged: {safe_result.files_triaged}. "
        f"Files evaluated by the configured model: {safe_result.files_evaluated_by_llm}. "
        f"Model calls made: {safe_result.llm_calls_made}.",
        "",
    ]
    if not safe_result.findings:
        lines += ["No compliance finding survived deterministic validation.", ""]
        return lines
    lines += [
        "| Control | Category | Severity | Confidence | Module | File | Line | Framework clauses | Deal consequence |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for finding in sorted(safe_result.findings, key=lambda item: (item.file_path, item.line_number, item.control_id)):
        lines.append(
            "| {control} | {category} | {severity} | {confidence:.2f} | {module} | {file} | {line} | {clauses} | {tag} |".format(
                control=escape_md_cell(finding.control_id),
                category=escape_md_cell(finding.signal_category),
                severity=escape_md_cell(finding.severity),
                confidence=finding.confidence,
                module=escape_md_cell(finding.module_path),
                file=escape_md_cell(finding.file_path),
                line=finding.line_number,
                clauses=escape_md_cell(", ".join(finding.framework_clauses)),
                tag=escape_md_cell(finding.deal_consequence_tag),
            )
        )
    lines.append("")
    return lines


def _render_safe_receipt_section(safe: dict[str, Any]) -> list[str]:
    lines = [
        "## Compliance drift signals (safe lane)",
        "",
        f"Status: {escape_md_cell(str(safe.get('status', '')))}. "
        f"Files triaged: {int(safe.get('files_triaged', 0))}. "
        f"Files evaluated by the configured model: {int(safe.get('files_evaluated_by_llm', 0))}. "
        f"Model calls made: {int(safe.get('llm_calls_made', 0))}.",
        "",
    ]
    findings = safe.get("findings") or []
    if not findings:
        lines += ["No compliance finding survived deterministic validation.", ""]
        return lines
    lines += [
        "| Control | Category | Severity | Confidence | Module | File | Line | Framework clauses | Deal consequence |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for finding in sorted(
        findings,
        key=lambda item: (
            str(item.get("file_path", "")),
            int(item.get("line_number", 0)),
            str(item.get("control_id", "")),
        ),
    ):
        clauses = ", ".join(str(item) for item in finding.get("framework_clauses", ()))
        lines.append(
            "| {control} | {category} | {severity} | {confidence:.2f} | {module} | {file} | {line} | {clauses} | {tag} |".format(
                control=escape_md_cell(str(finding.get("control_id", ""))),
                category=escape_md_cell(str(finding.get("signal_category", ""))),
                severity=escape_md_cell(str(finding.get("severity", ""))),
                confidence=float(finding.get("confidence", 0.0)),
                module=escape_md_cell(str(finding.get("module_path", ""))),
                file=escape_md_cell(str(finding.get("file_path", ""))),
                line=int(finding.get("line_number", 0)),
                clauses=escape_md_cell(clauses),
                tag=escape_md_cell(str(finding.get("deal_consequence_tag", ""))),
            )
        )
    lines.append("")
    return lines


def _render_yours_section(yours: dict[str, Any]) -> list[str]:
    lines = [
        "## IP and license hygiene (yours lane)",
        "",
        f"Status: {escape_md_cell(str(yours.get('status', '')))}. "
        f"Manifests scanned: {int(yours.get('manifests_scanned', 0))}. "
        f"SBOM used: {'yes' if yours.get('sbom_used') else 'no'}.",
        "",
    ]
    findings = yours.get("findings") or []
    if not findings:
        lines += ["No license or source-map finding was reported.", ""]
        return lines
    lines += [
        "| Rule | Severity | Manifest | Package | Version | License | Deal consequence |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for finding in findings:
        lines.append(
            "| {rule} | {severity} | {manifest} | {package} | {version} | {license} | {tag} |".format(
                rule=escape_md_cell(str(finding.get("rule_id", ""))),
                severity=escape_md_cell(str(finding.get("severity", ""))),
                manifest=escape_md_cell(str(finding.get("manifest_path", ""))),
                package=escape_md_cell(str(finding.get("package_name") or "—")),
                version=escape_md_cell(str(finding.get("package_version") or "—")),
                license=escape_md_cell(str(finding.get("spdx_id") or "—")),
                tag=escape_md_cell(str(finding.get("deal_consequence_tag", ""))),
            )
        )
    lines.append("")
    return lines


def _render_markdown_v2(summary: dict[str, Any]) -> str:
    lanes = summary.get("lanes", {})
    oversight = lanes.get("oversight", {})
    safe = lanes.get("safe_compliance", {})
    yours = lanes.get("yours_ip_hygiene", {})
    overview = oversight.get("repo_overview", {})
    modules = oversight.get("critical_path_modules", [])
    privacy = summary.get("privacy_policy", {})
    days = int(oversight.get("window_days", 0))
    reported = [m for m in modules if m.get("status") == "REPORTED"]
    suppressed = [m for m in modules if m.get("status") != "REPORTED"]
    high = [m for m in reported if m.get("risk_flag") == "HIGH_REVIEW_COMPRESSION"]

    lines: list[str] = ["# FirmSafe report", "", "## Run details and privacy notice", ""]
    lines += [
        "| Item | Value |",
        "| --- | --- |",
        f"| Generated (UTC) | {escape_md_cell(str(summary.get('generated_at_utc', '')))} |",
        f"| Scanner version | {escape_md_cell(str(summary.get('scanner_version', '')))} |",
        f"| Provider | {escape_md_cell(str(summary.get('vcs_provider', '')))} |",
        f"| Run type | {escape_md_cell(str(summary.get('run_type', '')))} |",
        f"| Mode | {escape_md_cell(str(summary.get('mode', 'internal')))} |",
        f"| Policy mode | {escape_md_cell(str(summary.get('policy_mode', '')))} |",
        f"| Scan window | {days} day{'s' if days != 1 else ''} |",
        f"| Frameworks | {escape_md_cell(', '.join(str(item) for item in summary.get('frameworks_active', [])) or '—')} |",
        "",
        (
            "Aggregate counts and directory paths only. No source code, diffs, account names, "
            "email addresses, commit hashes or pull request numbers are persisted in this report or its export."
        ),
        "",
        (
            f"This run applied k = {int(privacy.get('min_contributors_k', 3))} distinct contributors and "
            f"N = {int(privacy.get('min_large_prs_n', 3))} large critical code path pull requests. "
            f"Model egress target: {escape_md_cell(str(privacy.get('llm_egress_target', 'none')))}. "
            "Source code persisted: "
            f"{'yes' if privacy.get('source_code_persisted') else 'no'}."
        ),
        "",
        "## Critical code path review depth",
        "",
    ]
    if oversight.get("status") != "COMPLETED":
        lines += [f"Oversight lane status: {escape_md_cell(str(oversight.get('status', 'DISABLED')))}.", ""]
    elif not modules:
        lines += ["No critical code path module was touched by a merged pull request in the scan window.", ""]
    else:
        lines += [
            "| Module | Found by | Status | Large critical code path PRs | Copied PRs folded | Zero-comment approvals | Fast uncommented approvals | Median minutes from last change to approval | Commits after first review | Risk | Concentration | Change vs previous window |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for module in modules:
            name = escape_md_cell(str(module.get("module_path", "")))
            found = escape_md_cell(BASIS_LABELS.get(str(module.get("basis", "")), str(module.get("basis", ""))))
            if module.get("status") == "REPORTED":
                drift = module.get("drift_delta")
                if isinstance(drift, dict):
                    drift_text = f"{drift.get('direction', 'STABLE')} ({float(drift.get('zero_comment_approval_rate_delta', 0.0)):+.3f} zero-comment rate)"
                    if drift.get("median_approval_min_delta") is not None:
                        drift_text += f", {float(drift['median_approval_min_delta']):+.1f} min median"
                else:
                    drift_text = "—"
                lines.append(
                    "| {name} | {found} | Reported | {count} | {folded} | {zero} | {fast} | {median} | {post} | {risk} | {conc} | {drift} |".format(
                        name=name,
                        found=found,
                        count=int(module.get("large_critical_path_pr_count", 0)),
                        folded=int(module.get("folded_duplicate_pr_count", 0)),
                        zero=_rate(module.get("zero_comment_approval_rate")),
                        fast=_rate(module.get("fast_uncommented_approval_rate")),
                        median=(
                            "none"
                            if module.get("median_last_push_to_approval_min") is None
                            else f"{float(module['median_last_push_to_approval_min']):.1f}"
                        ),
                        post=_rate(module.get("post_first_review_commit_ratio")),
                        risk=escape_md_cell(RISK_LABELS.get(str(module.get("risk_flag", "")), str(module.get("risk_flag", "")))),
                        conc=escape_md_cell(str(module.get("concentration_risk") or "—")),
                        drift=escape_md_cell(drift_text),
                    )
                )
            else:
                reason = STATUS_SENTENCES.get(str(module.get("status", "")), "Suppressed.").format(
                    k=int(privacy.get("min_contributors_k", 3)),
                    n=int(privacy.get("min_large_prs_n", 3)),
                    window=int(privacy.get("contributor_window_days", 180)),
                    days=days,
                )
                lines.append(
                    f"| {name} | {found} | {escape_md_cell(reason)} No numbers are shown for this module. |"
                    " — | — | — | — | — | — | — | — | — |"
                )
        lines.append("")

    if summary.get("mode") == "diligence":
        continuity = oversight.get("diligence_continuity")
        lines += ["## Continuity (diligence)", ""]
        if isinstance(continuity, dict):
            buckets = continuity.get("modules_by_concentration_bucket", {})
            lines += [
                "Aggregate continuity counts only. No account names, individual scores or module rankings are exported.",
                "",
                "| Count | Value |",
                "| --- | --- |",
                f"| Single-maintainer modules | {int(continuity.get('single_maintainer_module_count', 0))} |",
                f"| Unowned critical code path modules | {int(continuity.get('unowned_critical_path_module_count', 0))} |",
                f"| Modules with top contributor share under 50% | {int(buckets.get('under_50_pct', 0))} |",
                f"| Modules with top contributor share 50–79% | {int(buckets.get('50_to_79_pct', 0))} |",
                f"| Modules with top contributor share 80% or more | {int(buckets.get('80_pct_or_more', 0))} |",
                "",
            ]
        else:
            lines += ["No continuity aggregate is available.", ""]

    lines += _render_yours_section(yours)
    lines += _render_safe_receipt_section(safe)

    lines += [
        "## SOC 2 governance crosswalk",
        "",
        "The table maps this report's outputs to two versions of the AICPA Trust Services Criteria. It "
        "supports conversations with auditors; running firmsafe does not make an organization compliant "
        "with SOC 2 or any other framework.",
        "",
        f"| Output | {SOC2_ACTIVE_COLUMN} | {SOC2_PROPOSED_COLUMN} |",
        "| --- | --- | --- |",
        "| Critical code path review-depth metrics | CC8.1: evidence that changes to the critical paths a repository names are reviewed before merge. | CC7.1–CC7.3: change management for internally developed software, including whether changes were reviewed before deployment. |",
        "| Compliance and license findings | CC8.1: evidence of change-management and third-party risk checks. | CC7.1–CC7.3 and CC8.1: control evidence for internally developed and acquired components. |",
        "| Verification receipt (`[FIRMSAFE-VERIFY-PASS]` with SHA-256) | CC8.1: gives an auditor a checksum of the exact export that was reviewed. | CC7.1–CC7.3 and CC8.1: binds the evidence to a specific, unmodified artifact. |",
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
            lines.append(f"- {escape_md_cell(str(module.get('module_path', '')))}")
    else:
        lines.append(
            "No module is flagged `HIGH_REVIEW_COMPRESSION`, so no drill is required from this report. "
            "Suppressed modules have no risk flag: see the table for why their numbers are withheld."
        )
    lines.append("")
    return "\n".join(lines)


def render_markdown(summary: dict[str, Any], safe_result: SafeLaneResult | None = None) -> str:
    """Render firmsafe-report.md from a verified summary."""
    if summary.get("schema_version") == SCHEMA_VERSION_V2:
        return _render_markdown_v2(summary)
    modules = summary["critical_path_modules"]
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
        f"| Critical code path pull requests | {int(overview['critical_path_merged_prs'])} ({_pct(float(overview['critical_path_pr_share_pct']) / 100)}) |",
        f"| Modules found | {len(modules)} ({len(reported)} reported, {len(suppressed)} suppressed) |",
        "",
        DISCLOSURE,
        "",
        (
            f"This run applied the thresholds k = {int(privacy['min_contributors_k'])} distinct contributors "
            f"over {int(privacy['contributor_window_days'])} days and N = {int(privacy['min_large_prs_n'])} large "
            f"critical code path pull requests over the {int(days)}-day scan window."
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
        "## Critical code path review depth",
        "",
    ]
    if not modules:
        lines += ["No critical code path module was touched by a merged pull request in the scan window.", ""]
    else:
        lines += [
            "| Module | Found by | Status | Large critical code path PRs | Copied PRs folded | Zero-comment approvals | Fast uncommented approvals | Median minutes from last change to approval | Commits after first review | Risk |",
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
                        count=int(module["large_critical_path_pr_count"]),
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
            "A large critical code path pull request adds or changes code and is not deletion-dominated: it has more than one added line per "
            "100 deleted lines in the module. Copies of one change count once, and the table keeps the review evidence of the "
            "earliest pull request opened for that change. Copied PRs folded is the number removed from the sample by this rule. "
            "A zero-comment approval is an approval by a person other than the author, with no comment, "
            "change request or substantive review and no pairing signal. A fast uncommented approval came "
            "within the configured minutes after the last change was ready for review. Rates are shares of "
            "the module's large critical code path pull requests.",
            "",
        ]
    if safe_result is not None:
        lines += _render_safe_section(safe_result)
    lines += [
        "## SOC 2 governance crosswalk",
        "",
        "The table maps this report's outputs to two versions of the AICPA Trust Services Criteria. It "
        "supports conversations with auditors; running firmsafe does not make an organization compliant "
        "with SOC 2 or any other framework.",
        "",
        f"| Output | {SOC2_ACTIVE_COLUMN} | {SOC2_PROPOSED_COLUMN} |",
        "| --- | --- | --- |",
        "| Critical code path review-depth metrics | CC8.1: evidence that changes to the critical paths a repository names are reviewed before merge. | CC7.1–CC7.3: change management for internally developed software, including whether changes were reviewed before deployment. |",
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


def write_markdown(
    path: str | Path,
    summary: dict[str, Any],
    safe_result: SafeLaneResult | None = None,
) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(render_markdown(summary, safe_result), encoding="utf-8")


# --- Optional PR/MR comments and SARIF --------------------------------------


def render_summary_comment(summary: dict[str, Any]) -> str:
    """Render an opt-in PR/MR comment from receipt fields only (no diff text or PII)."""
    if summary.get("schema_version") == SCHEMA_VERSION_V2:
        lanes = summary.get("lanes", {})
        oversight = lanes.get("oversight", {})
        safe = lanes.get("safe_compliance", {})
        yours = lanes.get("yours_ip_hygiene", {})
        lines = [
            "### FirmSafe check summary",
            "",
            f"Mode: {summary.get('mode', 'internal')}. Provider: {summary.get('vcs_provider', '')}.",
            f"Safe compliance findings: {sum(int(v) for v in safe.get('finding_counts', {}).values())}. "
            f"License hygiene findings: {sum(int(v) for v in yours.get('finding_counts', {}).values())}. "
            f"Oversight modules: {len(oversight.get('critical_path_modules', []))}.",
            "",
        ]
        safe_findings = safe.get("findings") or []
        if safe_findings:
            lines.append("**Compliance findings**")
            for finding in safe_findings:
                clauses = ", ".join(str(item) for item in finding.get("framework_clauses", ()))
                lines.append(
                    f"- `{finding.get('control_id', '')}` ({finding.get('severity', '')}) "
                    f"`{finding.get('file_path', '')}:{finding.get('line_number', 0)}` "
                    f"[{clauses}] — {finding.get('deal_consequence_tag', '')}"
                )
            lines.append("")
        yours_findings = yours.get("findings") or []
        if yours_findings:
            lines.append("**License and source-map findings**")
            for finding in yours_findings:
                package = finding.get("package_name")
                detail = f" `{package}`" if package else ""
                version = finding.get("package_version")
                if version:
                    detail += f" {version}"
                lines.append(
                    f"- `{finding.get('rule_id', '')}` ({finding.get('severity', '')}) "
                    f"`{finding.get('manifest_path', '')}`{detail} — {finding.get('deal_consequence_tag', '')}"
                )
            lines.append("")
        lines.append("No source code, diff text or personal data is included in this comment.")
        return "\n".join(lines)

    modules = summary.get("critical_path_modules", [])
    overview = summary.get("repo_overview", {})
    lines = [
        "### FirmSafe review-depth summary",
        "",
        f"Merged pull requests analyzed: {int(overview.get('total_merged_prs_analyzed', 0))}. "
        f"Critical code path pull requests: {int(overview.get('critical_path_merged_prs', 0))}. "
        f"Modules: {len(modules)}.",
        "",
    ]
    for module in modules:
        module_name = escape_md_cell(str(module.get("module_path", "")))
        if module.get("status") == "REPORTED":
            risk_flag = escape_md_cell(str(module.get("risk_flag", "")))
            lines.append(
                f"- `{module_name}` — {risk_flag}, "
                f"{int(module.get('large_critical_path_pr_count', 0))} large critical code path changes"
            )
        else:
            status = escape_md_cell(str(module.get("status", "")))
            lines.append(f"- `{module_name}` — {status}")
    lines.append("")
    lines.append("No source code, diff text or personal data is included in this comment.")
    return "\n".join(lines)


def render_inline_comment(finding: dict[str, Any], rule_kind: str) -> str:
    """Render one opt-in inline comment from a receipt finding, never model prose."""
    if rule_kind == "safe":
        clauses = ", ".join(str(item) for item in finding.get("framework_clauses", ()))
        return (
            f"FirmSafe `{finding.get('control_id', '')}` ({finding.get('severity', '')}, "
            f"{finding.get('signal_category', '')}). Framework clauses: {clauses}. "
            f"Deal consequence: {finding.get('deal_consequence_tag', '')}. "
            "Review the changed lines and see firmsafe-report.md for the structured finding."
        )
    package = finding.get("package_name") or finding.get("manifest_path", "")
    return (
        f"FirmSafe `{finding.get('rule_id', '')}` ({finding.get('severity', '')}): "
        f"{package}{(' ' + str(finding.get('package_version'))) if finding.get('package_version') else ''}. "
        f"License: {finding.get('spdx_id') or 'unknown'}. "
        f"Deal consequence: {finding.get('deal_consequence_tag', '')}."
    )


def build_sarif(summary: dict[str, Any]) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document from structured finding metadata only."""
    version = str(summary.get("scanner_version") or summary.get("schema_version") or "0.0.0")
    results: list[dict[str, Any]] = []
    if summary.get("schema_version") == SCHEMA_VERSION_V2:
        lanes = summary.get("lanes", {})
        level_for = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
        for finding in lanes.get("safe_compliance", {}).get("findings") or []:
            results.append(
                {
                    "ruleId": str(finding.get("control_id", "")),
                    "level": level_for.get(str(finding.get("severity", "")), "warning"),
                    "message": {
                        "text": (
                            f"{finding.get('signal_category', '')} "
                            f"({finding.get('deal_consequence_tag', '')})"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": str(finding.get("file_path", ""))},
                                "region": {"startLine": int(finding.get("line_number", 1))},
                            }
                        }
                    ],
                    "properties": {
                        "severity": str(finding.get("severity", "")),
                        "confidence": float(finding.get("confidence", 0.0)),
                        "framework_clauses": list(finding.get("framework_clauses", ())),
                    },
                }
            )
        for finding in lanes.get("yours_ip_hygiene", {}).get("findings") or []:
            package = finding.get("package_name") or finding.get("manifest_path", "")
            results.append(
                {
                    "ruleId": str(finding.get("rule_id", "")),
                    "level": level_for.get(str(finding.get("severity", "")), "warning"),
                    "message": {
                        "text": (
                            f"{package} {finding.get('package_version') or ''} "
                            f"license {finding.get('spdx_id') or 'unknown'} "
                            f"({finding.get('deal_consequence_tag', '')})"
                        ).strip()
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": str(finding.get("manifest_path", ""))},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "properties": {"severity": str(finding.get("severity", ""))},
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "firmsafe", "version": version}},
                "results": results,
            }
        ],
    }


def write_sarif(path: str | Path, summary: dict[str, Any]) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(
        json.dumps(build_sarif(summary), indent=2, ensure_ascii=True, sort_keys=True) + "\n",
        encoding="utf-8",
    )
