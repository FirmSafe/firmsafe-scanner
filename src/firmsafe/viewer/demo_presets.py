"""Deterministic synthetic receipt presets for the viewer demos.

All three presets are synthetic: no real person, company or repository is
named. Every receipt is a schema 0.2.0 export that passes
``verify_export.verify_json_bytes``. Timestamps and random seeds are fixed so
repeated calls produce byte-identical receipts.
"""

from __future__ import annotations

import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from typing import Any

from firmsafe.viewer.loader import (
    DEFAULT_REPORT_TITLE,
    bundle_from_raw_receipts,
)

DEMO_PRESETS: tuple[str, ...] = ("fintech", "ai-saas", "diligence")
PRESET_NAMES = DEMO_PRESETS

_BASE_TIMESTAMP = datetime(2026, 10, 5, 9, 0, 0, tzinfo=timezone.utc)
_WEEKS = 6
_SEEDS: dict[str, int] = {
    "fintech": 41019,
    "ai-saas": 52023,
    "diligence": 63031,
}


def _iso_week(week: int) -> str:
    moment = _BASE_TIMESTAMP + timedelta(days=7 * week)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _digest(preset: str, *parts: object) -> str:
    text = "|".join(["firmsafe-demo", preset, *[str(part) for part in parts]])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _require_preset(preset: str) -> str:
    if not isinstance(preset, str) or preset not in DEMO_PRESETS:
        raise ValueError("unknown demo preset")
    return preset


def _counts(keys: tuple[str, ...], findings: list[dict[str, Any]], field: str = "severity") -> dict[str, int]:
    result = {key: 0 for key in keys}
    for finding in findings:
        value = finding.get(field)
        if value in result:
            result[value] += 1
    return result


def _safe_finding(
    preset: str,
    control_id: str,
    signal_category: str,
    severity: str,
    confidence: float,
    module_path: str,
    file_path: str,
    line_number: int,
    framework_clauses: list[str],
    deal_consequence_tag: str,
) -> dict[str, Any]:
    return {
        "finding_id": _digest(preset, control_id, file_path),
        "control_id": control_id,
        "signal_category": signal_category,
        "severity": severity,
        "confidence": confidence,
        "module_path": module_path,
        "file_path": file_path,
        "line_number": line_number,
        "framework_clauses": list(framework_clauses),
        "deal_consequence_tag": deal_consequence_tag,
    }


def _yours_finding(
    rule_id: str,
    severity: str,
    manifest_path: str,
    package_name: str | None,
    package_version: str | None,
    spdx_id: str | None,
    deal_consequence_tag: str,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "manifest_path": manifest_path,
        "package_name": package_name,
        "package_version": package_version,
        "spdx_id": spdx_id,
        "deal_consequence_tag": deal_consequence_tag,
    }


def _reported_module(
    module_path: str,
    basis: str,
    large_pr_count: int,
    folded_count: int,
    zero_rate: float,
    fast_rate: float,
    median_min: float | None,
    post_review_ratio: float,
    risk_flag: str,
    *,
    drift_delta: dict[str, Any] | None = None,
    concentration_risk: str | None = None,
    include_concentration: bool = False,
) -> dict[str, Any]:
    module: dict[str, Any] = {
        "module_path": module_path,
        "status": "REPORTED",
        "basis": basis,
        "large_critical_path_pr_count": large_pr_count,
        "folded_duplicate_pr_count": folded_count,
        "zero_comment_approval_rate": zero_rate,
        "fast_uncommented_approval_rate": fast_rate,
        "median_last_push_to_approval_min": median_min,
        "post_first_review_commit_ratio": post_review_ratio,
        "risk_flag": risk_flag,
    }
    if drift_delta is not None:
        module["drift_delta"] = drift_delta
    else:
        module["drift_delta"] = None
    if include_concentration:
        module["concentration_risk"] = concentration_risk or "HEALTHY"
    return module


def _suppressed_module(module_path: str, status: str, basis: str) -> dict[str, Any]:
    return {"module_path": module_path, "status": status, "basis": basis}


def _overview(
    total: int,
    bots: int,
    critical_path: int,
    *,
    jitter: int = 0,
) -> dict[str, Any]:
    total_value = total + jitter
    critical_path_value = critical_path
    share = round((critical_path_value / total_value) * 100.0, 1) if total_value else 0.0
    return {
        "total_merged_prs_analyzed": total_value,
        "bots_and_excluded_prs_skipped": bots,
        "critical_path_merged_prs": critical_path_value,
        "critical_path_pr_share_pct": share,
    }


def _receipt(
    *,
    preset: str,
    week: int,
    vcs_provider: str,
    mode: str,
    frameworks_active: list[str],
    llm_egress_target: str,
    safe_status: str,
    files_triaged: int,
    files_evaluated: int,
    llm_calls: int,
    safe_findings: list[dict[str, Any]],
    manifests_scanned: int,
    sbom_used: bool,
    yours_findings: list[dict[str, Any]],
    overview: dict[str, Any],
    window_days: int,
    modules: list[dict[str, Any]],
    continuity: dict[str, Any] | None,
    run_type: str = "scan",
) -> dict[str, Any]:
    safe_counts = _counts(("CRITICAL", "HIGH", "MEDIUM", "LOW"), safe_findings)
    yours_counts = {"COPYLEFT_DENY": 0, "COPYLEFT_WARN": 0, "UNKNOWN_LICENSE": 0, "SOURCE_MAP": 0}
    for finding in yours_findings:
        rule_id = finding.get("rule_id")
        bucket = "SOURCE_MAP" if rule_id == "EXPOSED_SOURCE_MAP_CONFIG" else rule_id
        if bucket in yours_counts:
            yours_counts[bucket] += 1
    return {
        "schema_version": "0.2.0",
        "generated_at_utc": _iso_week(week),
        "scanner_version": "0.2.0",
        "vcs_provider": vcs_provider,
        "run_type": run_type,
        "mode": mode,
        "policy_mode": "cognitive_md",
        "policy_sha256": _digest(preset, "policy"),
        "frameworks_active": list(frameworks_active),
        "privacy_policy": {
            "source_code_persisted": False,
            "llm_egress_target": llm_egress_target,
            "min_contributors_k": 3,
            "min_large_prs_n": 3,
            "contributor_window_days": 180,
        },
        "lanes": {
            "safe_compliance": {
                "status": safe_status,
                "files_triaged": files_triaged,
                "files_evaluated_by_llm": files_evaluated,
                "llm_calls_made": llm_calls,
                "finding_counts": safe_counts,
                "findings": safe_findings,
            },
            "yours_ip_hygiene": {
                "status": "COMPLETED",
                "manifests_scanned": manifests_scanned,
                "sbom_used": sbom_used,
                "finding_counts": yours_counts,
                "findings": yours_findings,
            },
            "oversight": {
                "status": "COMPLETED",
                "window_days": window_days,
                "repo_overview": overview,
                "critical_path_modules": modules,
                "diligence_continuity": continuity,
            },
        },
    }


def _fintech_receipts() -> list[dict[str, Any]]:
    preset = "fintech"
    rng = random.Random(_SEEDS[preset])
    frameworks = ["ISO_27001_2022", "SOC_2", "GDPR", "DORA"]
    totals = [182, 201, 224, 243, 268, 291]
    bots = [38, 41, 45, 48, 52, 57]
    critical_path = [28, 33, 37, 40, 44, 48]
    ledger_rates = [
        (0.385, 0.154, 2.4, 0.12, "HIGH_REVIEW_COMPRESSION", "DEGRADING", 0.02),
        (0.385, 0.154, 2.1, 0.11, "HIGH_REVIEW_COMPRESSION", "DEGRADING", 0.03),
        (0.385, 0.154, 1.9, 0.10, "HIGH_REVIEW_COMPRESSION", "STABLE", 0.0),
        (0.280, 0.110, 4.8, 0.21, "MODERATE_REVIEW_COMPRESSION", "IMPROVING", -0.105),
        (0.220, 0.080, 9.5, 0.34, "MODERATE_REVIEW_COMPRESSION", "IMPROVING", -0.060),
        (0.154, 0.050, 14.2, 0.42, "HEALTHY_OVERSIGHT", "IMPROVING", -0.066),
    ]
    receipts: list[dict[str, Any]] = []
    for week in range(_WEEKS):
        zero, fast, median, post, risk, direction, delta = ledger_rates[week]
        ledger = _reported_module(
            "src/payments/ledger",
            "COGNITIVE_MD",
            large_pr_count=9 + week,
            folded_count=min(week, 2),
            zero_rate=zero,
            fast_rate=fast,
            median_min=median,
            post_review_ratio=post,
            risk_flag=risk,
            drift_delta={
                "zero_comment_approval_rate_delta": delta,
                "median_approval_min_delta": round(median - 2.4, 2),
                "direction": direction,
            },
        )
        checkout = _reported_module(
            "src/checkout",
            "COGNITIVE_MD",
            large_pr_count=6,
            folded_count=0,
            zero_rate=round(0.06 + 0.01 * (week % 2), 3),
            fast_rate=0.02,
            median_min=round(19.0 + week * 0.8, 1),
            post_review_ratio=0.52,
            risk_flag="HEALTHY_OVERSIGHT",
            drift_delta=None,
        )
        modules = [
            ledger,
            checkout,
            _suppressed_module("infra/kms", "SUPPRESSED_K_ANONYMITY", "CODEOWNERS"),
            _suppressed_module("src/webhooks", "SUPPRESSED_K_ANONYMITY", "KEYWORD"),
        ]
        if week < 3:
            safe_findings = [
                _safe_finding(
                    preset,
                    "FS-LOG-01",
                    "LOG_RETENTION_REDUCED",
                    "HIGH",
                    round(0.92 - 0.02 * week, 2),
                    "infra/observability",
                    "infra/observability/logging.tf",
                    40 + week,
                    ["ISO_27001_2022:A.8.15", "SOC_2:CC7.2", "GDPR:Art. 5(2)", "DORA:Art. 10"],
                    "AUDIT_EXCEPTION_RISK",
                )
            ]
            safe_status = "COMPLETED"
            files_triaged = 21
            files_evaluated = 17 - week
            llm_calls = 17 - week
        else:
            safe_findings = []
            safe_status = "NO_CONTROL_SIGNALS"
            files_triaged = 21
            files_evaluated = 4
            llm_calls = 4
        if week < 3:
            yours_findings = [
                _yours_finding(
                    "COPYLEFT_DENY",
                    "HIGH",
                    "package-lock.json",
                    "synthetic-pdf-render-kit",
                    "2.4.1",
                    "AGPL-3.0-only",
                    "IP_CHAIN_OF_TITLE_CONTAMINATION",
                )
            ]
        else:
            yours_findings = []
        receipts.append(
            _receipt(
                preset=preset,
                week=week,
                vcs_provider="gitlab",
                mode="internal",
                frameworks_active=frameworks,
                llm_egress_target="customer_mistral_eu",
                safe_status=safe_status,
                files_triaged=files_triaged,
                files_evaluated=files_evaluated,
                llm_calls=llm_calls,
                safe_findings=safe_findings,
                manifests_scanned=2,
                sbom_used=week >= 2,
                yours_findings=yours_findings,
                overview=_overview(totals[week], bots[week], critical_path[week], jitter=rng.randint(0, 2)),
                window_days=90,
                modules=modules,
                continuity=None,
            )
        )
    return receipts


def _ai_saas_receipts() -> list[dict[str, Any]]:
    preset = "ai-saas"
    rng = random.Random(_SEEDS[preset])
    frameworks = ["SOC_2", "GDPR", "EU_AI_ACT"]
    totals = [96, 112, 129, 141, 158, 174]
    bots = [14, 17, 19, 22, 24, 27]
    critical_path = [17, 21, 24, 27, 30, 34]
    gateway_rates = [
        (0.42, 0.18, 2.2, 0.10, "HIGH_REVIEW_COMPRESSION"),
        (0.41, 0.17, 2.5, 0.12, "HIGH_REVIEW_COMPRESSION"),
        (0.39, 0.15, 2.9, 0.14, "HIGH_REVIEW_COMPRESSION"),
        (0.32, 0.12, 5.4, 0.22, "MODERATE_REVIEW_COMPRESSION"),
        (0.24, 0.08, 9.1, 0.34, "MODERATE_REVIEW_COMPRESSION"),
        (0.16, 0.05, 15.3, 0.45, "HEALTHY_OVERSIGHT"),
    ]
    receipts: list[dict[str, Any]] = []
    for week in range(_WEEKS):
        zero, fast, median, post, risk = gateway_rates[week]
        modules = [
            _reported_module(
                "src/ai/gateway",
                "COGNITIVE_MD",
                large_pr_count=8 + week,
                folded_count=1 if week < 2 else 2,
                zero_rate=zero,
                fast_rate=fast,
                median_min=median,
                post_review_ratio=post,
                risk_flag=risk,
                drift_delta={
                    "zero_comment_approval_rate_delta": round(-0.04 * max(week - 2, 0), 2),
                    "direction": "IMPROVING" if week >= 3 else "STABLE",
                },
            ),
            _reported_module(
                "src/ai/prompts",
                "COGNITIVE_MD",
                large_pr_count=5 + (week // 2),
                folded_count=0,
                zero_rate=round(0.18 - 0.01 * week, 3),
                fast_rate=0.06,
                median_min=round(11.0 + week, 1),
                post_review_ratio=0.38,
                risk_flag="MODERATE_REVIEW_COMPRESSION" if week < 4 else "HEALTHY_OVERSIGHT",
                drift_delta=None,
            ),
            _suppressed_module("src/billing", "SUPPRESSED_LOW_SAMPLE", "FILE_TREE"),
        ]
        safe_findings: list[dict[str, Any]] = []
        if week <= 4:
            safe_findings.append(
                _safe_finding(
                    preset,
                    "FS-AI-01",
                    "EXTERNAL_MODEL_CALL_ADDED",
                    "HIGH",
                    0.91,
                    "src/ai/gateway",
                    "src/ai/gateway/provider.ts",
                    87,
                    [
                        "SOC_2:CC6.1",
                        "SOC_2:C1.1",
                        "GDPR:Art. 6",
                        "GDPR:Art. 28",
                        "EU_AI_ACT:Art. 12",
                        "EU_AI_ACT:Art. 50",
                    ],
                    "AI_DATA_EGRESS_RISK",
                )
            )
        if 1 <= week <= 4:
            safe_findings.append(
                _safe_finding(
                    preset,
                    "FS-AI-02",
                    "AUTOMATED_DECISION_WITHOUT_OVERRIDE",
                    "CRITICAL",
                    0.95,
                    "src/ai/gateway",
                    "src/ai/gateway/decision.ts",
                    114,
                    ["SOC_2:CC8.1", "GDPR:Art. 22", "EU_AI_ACT:Art. 14"],
                    "AI_DECISION_RISK",
                )
            )
        safe_status = "COMPLETED" if safe_findings else "NO_CONTROL_SIGNALS"
        if week <= 4:
            yours_findings = [
                _yours_finding(
                    "EXPOSED_SOURCE_MAP_CONFIG",
                    "HIGH",
                    "next.config.js",
                    None,
                    None,
                    None,
                    "SOURCE_MAP_SOURCE_DISCLOSURE",
                )
            ]
        else:
            yours_findings = []
        evaluated = [9, 9, 7, 6, 4, 3][week]
        receipts.append(
            _receipt(
                preset=preset,
                week=week,
                vcs_provider="github",
                mode="internal",
                frameworks_active=frameworks,
                llm_egress_target="customer_bedrock_eu",
                safe_status=safe_status,
                files_triaged=14,
                files_evaluated=evaluated,
                llm_calls=evaluated,
                safe_findings=safe_findings,
                manifests_scanned=2,
                sbom_used=week >= 3,
                yours_findings=yours_findings,
                overview=_overview(totals[week], bots[week], critical_path[week], jitter=rng.randint(0, 2)),
                window_days=90,
                modules=modules,
                continuity=None,
            )
        )
    return receipts


def _diligence_receipts() -> list[dict[str, Any]]:
    preset = "diligence"
    rng = random.Random(_SEEDS[preset])
    frameworks = ["ISO_27001_2022", "SOC_2", "GDPR", "EU_AI_ACT", "DORA"]
    totals = [214, 231, 249, 262, 280, 301]
    bots = [31, 34, 36, 39, 42, 46]
    critical_path = [34, 37, 40, 43, 46, 50]
    receipts: list[dict[str, Any]] = []
    for week in range(_WEEKS):
        modules = [
            _reported_module(
                "src/core/ledger",
                "COGNITIVE_MD",
                large_pr_count=11,
                folded_count=1,
                zero_rate=[0.36, 0.34, 0.30, 0.26, 0.22, 0.18][week],
                fast_rate=[0.14, 0.13, 0.11, 0.09, 0.07, 0.05][week],
                median_min=[2.8, 3.2, 4.6, 6.1, 8.8, 12.4][week],
                post_review_ratio=[0.16, 0.18, 0.24, 0.30, 0.36, 0.41][week],
                risk_flag=[
                    "HIGH_REVIEW_COMPRESSION",
                    "HIGH_REVIEW_COMPRESSION",
                    "MODERATE_REVIEW_COMPRESSION",
                    "MODERATE_REVIEW_COMPRESSION",
                    "MODERATE_REVIEW_COMPRESSION",
                    "HEALTHY_OVERSIGHT",
                ][week],
                drift_delta={
                    "zero_comment_approval_rate_delta": round(-0.03 * week, 2),
                    "direction": "IMPROVING" if week >= 2 else "STABLE",
                },
                include_concentration=True,
                concentration_risk="HEALTHY",
            ),
            _reported_module(
                "src/billing/invoicing",
                "CODEOWNERS",
                large_pr_count=7,
                folded_count=0,
                zero_rate=round(0.28 - 0.02 * week, 2),
                fast_rate=round(0.09 - 0.008 * week, 3),
                median_min=round(6.4 + week * 1.1, 1),
                post_review_ratio=round(0.27 + week * 0.02, 2),
                risk_flag="MODERATE_REVIEW_COMPRESSION" if week < 4 else "HEALTHY_OVERSIGHT",
                drift_delta=None,
                include_concentration=True,
                concentration_risk="MODERATE_CONCENTRATION",
            ),
            _reported_module(
                "src/auth/tokens",
                "COGNITIVE_MD",
                large_pr_count=6,
                folded_count=0,
                zero_rate=round(0.10 + 0.01 * week, 2),
                fast_rate=0.03,
                median_min=round(14.0 + week * 0.6, 1),
                post_review_ratio=0.44,
                risk_flag="HEALTHY_OVERSIGHT",
                drift_delta=None,
                include_concentration=True,
                concentration_risk="HEALTHY",
            ),
            _reported_module(
                "src/webhooks",
                "KEYWORD",
                large_pr_count=4,
                folded_count=0,
                zero_rate=round(0.20 - 0.01 * week, 2),
                fast_rate=0.06,
                median_min=round(10.0 + week, 1),
                post_review_ratio=0.31,
                risk_flag="MODERATE_REVIEW_COMPRESSION" if week < 3 else "HEALTHY_OVERSIGHT",
                drift_delta=None,
                include_concentration=True,
                concentration_risk="MODERATE_CONCENTRATION",
            ),
            _suppressed_module("src/ownership/legacy", "SUPPRESSED_K_ANONYMITY", "CODEOWNERS"),
            _suppressed_module("infra/deploy", "SUPPRESSED_LOW_SAMPLE", "FILE_TREE"),
        ]
        safe_findings: list[dict[str, Any]] = []
        if week <= 3:
            safe_findings.append(
                _safe_finding(
                    preset,
                    "FS-DATA-01",
                    "NEW_PERSONAL_DATA_WITHOUT_LIFECYCLE",
                    "MEDIUM",
                    0.84,
                    "src/billing/invoicing",
                    "src/billing/invoicing/customer_record.py",
                    63,
                    ["ISO_27001_2022:A.8.10", "SOC_2:P4.2", "GDPR:Art. 5(1)(e)", "GDPR:Art. 17"],
                    "DATA_PROTECTION_OBLIGATION",
                )
            )
        if week <= 2:
            safe_findings.append(
                _safe_finding(
                    preset,
                    "FS-AUTH-01",
                    "AUTH_CHECK_REMOVED",
                    "HIGH",
                    0.9,
                    "src/auth/tokens",
                    "src/auth/tokens/session.py",
                    52,
                    ["ISO_27001_2022:A.8.3", "SOC_2:CC6.1", "GDPR:Art. 32", "DORA:Art. 9(4)(c)"],
                    "ACCESS_CONTROL_GAP",
                )
            )
        if week <= 1:
            safe_findings.append(
                _safe_finding(
                    preset,
                    "FS-LOG-01",
                    "LOG_RETENTION_REDUCED",
                    "HIGH",
                    0.88,
                    "infra/deploy",
                    "infra/deploy/audit.tf",
                    71,
                    ["ISO_27001_2022:A.8.15", "SOC_2:CC7.2", "GDPR:Art. 5(2)", "DORA:Art. 10"],
                    "AUDIT_EXCEPTION_RISK",
                )
            )
        safe_status = "COMPLETED" if safe_findings else "NO_CONTROL_SIGNALS"
        yours_findings = [
            _yours_finding(
                "COPYLEFT_DENY",
                "HIGH",
                "package-lock.json",
                "synthetic-pdf-render-kit",
                "2.4.1",
                "AGPL-3.0-only",
                "IP_CHAIN_OF_TITLE_CONTAMINATION",
            )
        ]
        if week <= 3:
            yours_findings.insert(
                0,
                _yours_finding(
                    "COPYLEFT_DENY",
                    "CRITICAL",
                    "package-lock.json",
                    "synthetic-embed-runtime",
                    "1.8.2",
                    "SSPL-1.0",
                    "IP_CHAIN_OF_TITLE_CONTAMINATION",
                ),
            )
        if week <= 2:
            evaluated = 8 - week
        else:
            evaluated = 3
        receipts.append(
            _receipt(
                preset=preset,
                week=week,
                vcs_provider="github",
                mode="diligence",
                frameworks_active=frameworks,
                llm_egress_target="customer_mistral_eu",
                safe_status=safe_status,
                files_triaged=17,
                files_evaluated=evaluated,
                llm_calls=evaluated,
                safe_findings=safe_findings,
                manifests_scanned=2,
                sbom_used=week >= 2,
                yours_findings=yours_findings,
                overview=_overview(totals[week], bots[week], critical_path[week], jitter=rng.randint(0, 2)),
                window_days=180,
                modules=modules,
                continuity={
                    "single_maintainer_module_count": 3,
                    "unowned_critical_path_module_count": 2,
                    "modules_by_concentration_bucket": {
                        "under_50_pct": 1,
                        "50_to_79_pct": 2,
                        "80_pct_or_more": 3,
                    },
                },
            )
        )
    return receipts


def build_demo_receipts(preset: str = "fintech") -> list[dict[str, Any]]:
    """Return the six chronological JSON receipt documents for a preset."""
    name = _require_preset(preset)
    if name == "fintech":
        return _fintech_receipts()
    if name == "ai-saas":
        return _ai_saas_receipts()
    return _diligence_receipts()


def demo_receipt_files(preset: str = "fintech") -> list[tuple[str, bytes]]:
    """Return (source_filename, canonical JSON bytes) pairs for a preset."""
    name = _require_preset(preset)
    files: list[tuple[str, bytes]] = []
    for week, document in enumerate(build_demo_receipts(name), start=1):
        text = json.dumps(document, indent=2, ensure_ascii=True) + "\n"
        files.append((f"{name}-demo-week-{week}.json", text.encode("utf-8")))
    return files


def build_demo_bundle(
    preset: str = "fintech",
    *,
    report_title: str | None = None,
    show_benchmark_overlay: bool = True,
    rendered_at_utc: str | None = None,
) -> dict[str, Any]:
    """Build a verified bundle from a deterministic synthetic demo preset.

    Unless an explicit timestamp is given, ``rendered_at_utc`` is derived from
    the latest receipt timestamp, so repeated runs produce identical bundles.
    """
    name = _require_preset(preset)
    receipts = build_demo_receipts(name)
    derived_timestamp = max(item["generated_at_utc"] for item in receipts)
    return bundle_from_raw_receipts(
        demo_receipt_files(name),
        report_title=report_title or DEFAULT_REPORT_TITLE,
        show_benchmark_overlay=show_benchmark_overlay,
        is_demo=True,
        demo_preset=name,
        rendered_at_utc=rendered_at_utc or derived_timestamp,
    )


def build_empty_shell_bundle(
    preset: str = "fintech",
    *,
    report_title: str | None = None,
    show_benchmark_overlay: bool = True,
    rendered_at_utc: str | None = None,
) -> dict[str, Any]:
    """Build an empty viewer bundle with one verified synthetic demo set.

    The page starts with no receipts. The demo set sits under ``demo_bundle``,
    the key the browser script reads when its "Load Synthetic Demo" action is
    used, so a hosted empty shell can offer the demo without network access.
    """
    name = _require_preset(preset)
    demo = build_demo_bundle(
        name,
        report_title=report_title or DEFAULT_REPORT_TITLE,
        show_benchmark_overlay=show_benchmark_overlay,
        rendered_at_utc=rendered_at_utc,
    )
    return {
        "bundle_version": demo["bundle_version"],
        "rendered_at_utc": demo["rendered_at_utc"],
        "report_title": demo["report_title"],
        "is_demo": False,
        "demo_preset": None,
        "show_benchmark_overlay": bool(show_benchmark_overlay),
        "benchmark_reference": demo["benchmark_reference"],
        "crosswalk_catalog": demo["crosswalk_catalog"],
        "receipts": [],
        "demo_bundle": {
            "demo_preset": name,
            "receipts": demo["receipts"],
        },
    }


# Intuitive aliases for CLI and test callers.
generate_demo_receipts = build_demo_receipts
load_demo_bundle = build_demo_bundle
load_empty_shell_bundle = build_empty_shell_bundle

__all__ = [
    "DEMO_PRESETS",
    "PRESET_NAMES",
    "build_demo_bundle",
    "build_demo_receipts",
    "build_empty_shell_bundle",
    "demo_receipt_files",
    "generate_demo_receipts",
    "load_demo_bundle",
    "load_empty_shell_bundle",
]
