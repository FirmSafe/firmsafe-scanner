"""Deterministic synthetic demo presets pass the verifier and tell their stories."""

from __future__ import annotations

import hashlib
import json

import pytest

from firmsafe import verify_export as ve
from firmsafe.viewer.demo_presets import (
    DEMO_PRESETS,
    build_demo_bundle,
    build_demo_receipts,
    demo_receipt_files,
)


def serialize(document: dict) -> bytes:
    return (json.dumps(document, indent=2, ensure_ascii=True) + "\n").encode("utf-8")


@pytest.mark.parametrize("preset", DEMO_PRESETS)
def test_every_preset_receipt_passes_the_verifier(preset):
    receipts = build_demo_receipts(preset)
    assert len(receipts) == 6
    timestamps = [receipt["generated_at_utc"] for receipt in receipts]
    assert timestamps == sorted(timestamps)
    assert timestamps[0] == "2026-10-05T09:00:00Z"
    assert timestamps[-1] == "2026-11-09T09:00:00Z"
    for document in receipts:
        raw = serialize(document)
        assert ve.verify_json_bytes(raw) == hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize("preset", DEMO_PRESETS)
def test_every_preset_bundle_is_marked_as_demo_and_verified(preset):
    bundle = build_demo_bundle(preset, rendered_at_utc="2026-12-19T15:00:00Z")
    assert bundle["is_demo"] is True
    assert bundle["demo_preset"] == preset
    assert bundle["rendered_at_utc"] == "2026-12-19T15:00:00Z"
    assert len(bundle["receipts"]) == 6
    for index, receipt in enumerate(bundle["receipts"]):
        assert receipt["receipt_index"] == index
        assert receipt["is_demo"] is True
        assert receipt["demo_preset"] == preset
        raw = receipt["canonical_json"].encode("utf-8")
        assert hashlib.sha256(raw).hexdigest() == receipt["sha256"]
        assert ve.verify_json_bytes(raw) == receipt["sha256"]
        assert receipt["source_filename"].startswith(f"{preset}-demo-week-")


@pytest.mark.parametrize("preset", DEMO_PRESETS)
def test_presets_are_deterministic(preset):
    assert build_demo_receipts(preset) == build_demo_receipts(preset)
    assert demo_receipt_files(preset) == demo_receipt_files(preset)
    first = build_demo_bundle(preset)
    second = build_demo_bundle(preset)
    assert first == second
    assert first["rendered_at_utc"] == "2026-11-09T09:00:00Z"
    assert first["rendered_at_utc"] == first["receipts"][-1]["normalized"]["generated_at_utc"]
    explicit = build_demo_bundle(preset, rendered_at_utc="2026-12-19T15:00:00Z")
    assert explicit["rendered_at_utc"] == "2026-12-19T15:00:00Z"


def test_unknown_preset_is_rejected():
    with pytest.raises(ValueError):
        build_demo_receipts("unknown")
    with pytest.raises(ValueError):
        demo_receipt_files("unknown")
    with pytest.raises(ValueError):
        build_demo_bundle("unknown")


def test_fintech_story_arc():
    receipts = build_demo_receipts("fintech")
    assert all(item["vcs_provider"] == "gitlab" for item in receipts)
    assert all(item["mode"] == "internal" for item in receipts)
    assert all(
        item["privacy_policy"]["llm_egress_target"] == "customer_mistral_eu"
        for item in receipts
    )
    assert all(
        set(item["frameworks_active"])
        == {"ISO_27001_2022", "SOC_2", "GDPR", "DORA"}
        for item in receipts
    )

    for week in range(3):
        document = receipts[week]
        safe = document["lanes"]["safe_compliance"]
        assert [item["control_id"] for item in safe["findings"]] == ["FS-LOG-01"]
        assert safe["finding_counts"]["HIGH"] == 1
        yours = document["lanes"]["yours_ip_hygiene"]
        assert yours["findings"][0]["rule_id"] == "COPYLEFT_DENY"
        assert yours["findings"][0]["spdx_id"] == "AGPL-3.0-only"
        ledger = document["lanes"]["oversight"]["critical_path_modules"][0]
        assert ledger["module_path"] == "src/payments/ledger"
        assert ledger["zero_comment_approval_rate"] == 0.385
        assert ledger["fast_uncommented_approval_rate"] == 0.154
        assert ledger["risk_flag"] == "HIGH_REVIEW_COMPRESSION"

    for week in range(3, 6):
        document = receipts[week]
        assert document["lanes"]["safe_compliance"]["findings"] == []
        assert document["lanes"]["yours_ip_hygiene"]["findings"] == []
        safe = document["lanes"]["safe_compliance"]
        assert safe["files_triaged"] == 21
        assert safe["files_evaluated_by_llm"] == 4
        skipped_ratio = (safe["files_triaged"] - safe["files_evaluated_by_llm"]) / safe["files_triaged"]
        assert round(skipped_ratio * 100) == 81
        ledger = document["lanes"]["oversight"]["critical_path_modules"][0]
        assert ledger["risk_flag"] != "HIGH_REVIEW_COMPRESSION"
        modules = {item["module_path"]: item for item in document["lanes"]["oversight"]["critical_path_modules"]}
        assert modules["infra/kms"]["status"] == "SUPPRESSED_K_ANONYMITY"
        assert modules["src/webhooks"]["status"] == "SUPPRESSED_K_ANONYMITY"


def test_ai_saas_story_arc():
    receipts = build_demo_receipts("ai-saas")
    assert all(item["vcs_provider"] == "github" for item in receipts)
    assert all(
        set(item["frameworks_active"]) == {"SOC_2", "GDPR", "EU_AI_ACT"}
        for item in receipts
    )
    assert all(
        item["privacy_policy"]["llm_egress_target"] == "customer_bedrock_eu"
        for item in receipts
    )

    def controls(document: dict) -> set[str]:
        return {
            finding["control_id"]
            for finding in document["lanes"]["safe_compliance"]["findings"]
        }

    assert "FS-AI-01" in controls(receipts[0])
    assert "FS-AI-02" in controls(receipts[1])
    ai02 = next(
        finding
        for finding in receipts[1]["lanes"]["safe_compliance"]["findings"]
        if finding["control_id"] == "FS-AI-02"
    )
    assert "EU_AI_ACT:Art. 14" in ai02["framework_clauses"]

    source_map_weeks = [
        week
        for week, document in enumerate(receipts)
        if any(
            finding["rule_id"] == "EXPOSED_SOURCE_MAP_CONFIG"
            and finding["manifest_path"] == "next.config.js"
            for finding in document["lanes"]["yours_ip_hygiene"]["findings"]
        )
    ]
    assert source_map_weeks == [0, 1, 2, 3, 4]
    for week in source_map_weeks:
        counts = receipts[week]["lanes"]["yours_ip_hygiene"]["finding_counts"]
        assert counts["SOURCE_MAP"] == 1
    assert controls(receipts[-1]) == set()


def test_diligence_story_arc():
    receipts = build_demo_receipts("diligence")
    assert all(item["mode"] == "diligence" for item in receipts)
    for document in receipts:
        continuity = document["lanes"]["oversight"]["diligence_continuity"]
        assert continuity is not None
        assert continuity["single_maintainer_module_count"] == 3
        assert continuity["unowned_critical_path_module_count"] == 2
        assert set(continuity["modules_by_concentration_bucket"]) == {
            "under_50_pct",
            "50_to_79_pct",
            "80_pct_or_more",
        }

    first_yours = receipts[0]["lanes"]["yours_ip_hygiene"]["findings"]
    spdx = {finding["spdx_id"] for finding in first_yours}
    assert {"SSPL-1.0", "AGPL-3.0-only"} <= spdx
    assert all(
        finding["deal_consequence_tag"] == "IP_CHAIN_OF_TITLE_CONTAMINATION"
        for finding in first_yours
    )
    # SSPL resolves in week 5 while the AGPL dependency persists through week 6.
    assert {finding["spdx_id"] for finding in receipts[3]["lanes"]["yours_ip_hygiene"]["findings"]} == {
        "SSPL-1.0",
        "AGPL-3.0-only",
    }
    assert {finding["spdx_id"] for finding in receipts[-1]["lanes"]["yours_ip_hygiene"]["findings"]} == {
        "AGPL-3.0-only",
    }
    tags = {
        finding["deal_consequence_tag"]
        for document in receipts
        for finding in document["lanes"]["safe_compliance"]["findings"]
    }
    assert {"AUDIT_EXCEPTION_RISK", "ACCESS_CONTROL_GAP", "DATA_PROTECTION_OBLIGATION"} <= tags
