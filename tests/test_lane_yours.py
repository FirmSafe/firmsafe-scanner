"""Lane B deterministic license, SBOM and source-map tests on recorded fixtures."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from firmsafe.lanes import yours
from firmsafe.models import (
    DEFAULT_COPYLEFT_DENY,
    MAX_MANIFEST_PATH_CHARS,
    MAX_PACKAGE_NAME_CHARS,
    MAX_PACKAGE_VERSION_CHARS,
    YOURS_RULE_COPYLEFT_DENY,
    YOURS_RULE_COPYLEFT_WARN,
    YOURS_RULE_EXPOSED_SOURCE_MAP,
    YOURS_RULE_UNKNOWN_LICENSE,
    CognitivePolicy,
    YoursFinding,
    YoursIPHygieneConfig,
    YoursLaneResult,
)
from firmsafe.policy import load_policy

REPO_ROOT = Path(__file__).resolve().parents[1]
YOURS_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "yours"
LICENSE_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "licenses"


def by_package(result: YoursLaneResult) -> dict[str, str]:
    return {f.package_name or "": f.rule_id for f in result.findings if f.package_name}


def test_npm_lockfile_detects_denied_warned_and_unknown_licenses():
    result = yours.scan_paths([YOURS_FIXTURES / "package-lock.json"])
    assert result.status == "COMPLETED"
    assert result.manifests_scanned == 1
    assert result.sbom_used is False
    found = by_package(result)
    assert found["agpl-lib"] == YOURS_RULE_COPYLEFT_DENY
    assert found["gpl-lib"] == YOURS_RULE_COPYLEFT_DENY
    assert found["sspl-lib"] == YOURS_RULE_COPYLEFT_DENY
    assert found["lgpl-lib"] == YOURS_RULE_COPYLEFT_WARN
    assert found["mpl-lib"] == YOURS_RULE_COPYLEFT_WARN
    assert found["busl-lib"] == YOURS_RULE_COPYLEFT_WARN
    assert found["mystery-lib"] == YOURS_RULE_UNKNOWN_LICENSE
    assert "permissive-lib" not in found
    assert result.finding_counts == {
        "COPYLEFT_DENY": 3,
        "COPYLEFT_WARN": 3,
        "UNKNOWN_LICENSE": 1,
        "SOURCE_MAP": 0,
    }
    agpl = next(f for f in result.findings if f.package_name == "agpl-lib")
    assert agpl.severity == "HIGH"
    assert agpl.spdx_id == "AGPL-3.0-only"
    assert agpl.deal_consequence_tag == "IP_CHAIN_OF_TITLE_CONTAMINATION"
    assert agpl.manifest_path.endswith("package-lock.json")


def test_poetry_lockfile_detects_denied_and_warned_licenses():
    result = yours.scan_paths([YOURS_FIXTURES / "poetry.lock"], root=YOURS_FIXTURES)
    found = by_package(result)
    assert found["agpl-py"] == YOURS_RULE_COPYLEFT_DENY
    assert found["gpl-py"] == YOURS_RULE_COPYLEFT_DENY
    assert found["sspl-py"] == YOURS_RULE_COPYLEFT_DENY
    assert found["lgpl-py"] == YOURS_RULE_COPYLEFT_WARN
    assert "permissive-py" not in found
    assert {f.manifest_path for f in result.findings} == {"poetry.lock"}
    assert result.finding_counts["COPYLEFT_DENY"] == 3
    assert result.finding_counts["COPYLEFT_WARN"] == 1


def test_cargo_lockfile_detects_denied_and_warned_licenses():
    result = yours.scan_paths([YOURS_FIXTURES / "Cargo.lock"])
    found = by_package(result)
    assert found["agpl-rs"] == YOURS_RULE_COPYLEFT_DENY
    assert found["gpl-rs"] == YOURS_RULE_COPYLEFT_DENY
    assert found["sspl-rs"] == YOURS_RULE_COPYLEFT_DENY
    assert found["mpl-rs"] == YOURS_RULE_COPYLEFT_WARN
    assert "permissive-rs" not in found
    assert result.manifests_scanned == 1


def test_cyclonedx_sbom_detects_denied_warned_and_unknown_licenses():
    result = yours.scan_paths([], sbom_paths=[YOURS_FIXTURES / "sbom.cdx.json"])
    assert result.manifests_scanned == 0
    assert result.sbom_used is True
    found = by_package(result)
    assert found["cdx-agpl"] == YOURS_RULE_COPYLEFT_DENY
    assert found["cdx-gpl"] == YOURS_RULE_COPYLEFT_DENY
    assert found["cdx-lgpl"] == YOURS_RULE_COPYLEFT_WARN
    assert found["cdx-missing"] == YOURS_RULE_UNKNOWN_LICENSE
    assert "cdx-permissive" not in found


def test_spdx_sbom_detects_denied_warned_and_unknown_licenses():
    result = yours.scan_paths([YOURS_FIXTURES / "sbom.spdx.json"])
    assert result.sbom_used is True
    found = by_package(result)
    assert found["spdx-agpl"] == YOURS_RULE_COPYLEFT_DENY
    assert found["spdx-declared-gpl"] == YOURS_RULE_COPYLEFT_DENY
    assert found["spdx-warn"] == YOURS_RULE_COPYLEFT_WARN
    assert found["spdx-unknown"] == YOURS_RULE_UNKNOWN_LICENSE
    assert "spdx-permissive" not in found


def test_source_map_detection_flags_exposed_and_ignores_hidden_configs():
    sourcemaps = YOURS_FIXTURES / "sourcemaps"
    result = yours.scan_paths(sorted(sourcemaps.iterdir()), root=YOURS_FIXTURES)
    exposed = {f.manifest_path for f in result.findings if f.rule_id == YOURS_RULE_EXPOSED_SOURCE_MAP}
    assert exposed == {
        "sourcemaps/next.config.js",
        "sourcemaps/tsconfig.json",
        "sourcemaps/vite.config.ts",
    }
    assert result.finding_counts["SOURCE_MAP"] == 3
    assert all(
        f.package_name is None and f.spdx_id is None and f.manifest_path.endswith((".js", ".json", ".ts"))
        for f in result.findings
    )


def test_repository_scan_covers_manifests_sboms_and_source_maps():
    result = yours.scan_repository(YOURS_FIXTURES)
    assert result.manifests_scanned == 3
    assert result.sbom_used is True
    assert result.finding_counts == {
        "COPYLEFT_DENY": 13,
        "COPYLEFT_WARN": 7,
        "UNKNOWN_LICENSE": 3,
        "SOURCE_MAP": 3,
    }
    assert len(result.findings) == 26


def test_scan_file_and_helpers_return_receipt_safe_findings():
    findings = yours.scan_file(YOURS_FIXTURES / "package-lock.json")
    assert any(f.rule_id == YOURS_RULE_COPYLEFT_DENY for f in findings)
    locked = yours.scan_lockfile(YOURS_FIXTURES / "Cargo.lock")
    assert any(f.rule_id == YOURS_RULE_COPYLEFT_DENY for f in locked)
    sbom = yours.scan_sbom(YOURS_FIXTURES / "sbom.cdx.json")
    assert any(f.rule_id == YOURS_RULE_COPYLEFT_DENY for f in sbom)
    maps = yours.detect_source_map_configs([YOURS_FIXTURES / "sourcemaps" / "vite.config.ts"])
    assert len(maps) == 1 and maps[0].rule_id == YOURS_RULE_EXPOSED_SOURCE_MAP


def test_receipt_contains_only_allowed_fields_and_never_file_contents(tmp_path):
    source = tmp_path / "package-lock.json"
    source.write_text(
        json.dumps(
            {
                "name": "secret-app",
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/denied": {
                        "version": "1.0.0",
                        "license": "AGPL-3.0-only",
                    },
                    "node_modules/weird": {
                        "version": "2.0.0",
                        "license": "PRIVATE-INTERNAL-TOKEN-123",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    result = yours.scan_paths([source])
    receipt = result.to_receipt()
    assert set(receipt) == {
        "status",
        "manifests_scanned",
        "sbom_used",
        "finding_counts",
        "findings",
    }
    allowed = {
        "rule_id",
        "severity",
        "manifest_path",
        "package_name",
        "package_version",
        "spdx_id",
        "deal_consequence_tag",
    }
    for finding in receipt["findings"]:
        assert set(finding) == allowed
    dumped = json.dumps(receipt)
    assert "PRIVATE-INTERNAL-TOKEN-123" not in dumped
    assert "secret-app" not in dumped
    assert str(tmp_path) not in dumped
    assert receipt["findings"][0]["manifest_path"] == "package-lock.json"
    unknown = [f for f in receipt["findings"] if f["rule_id"] == YOURS_RULE_UNKNOWN_LICENSE]
    assert unknown and unknown[0]["spdx_id"] == "UNKNOWN"


def test_v2_policy_overrides_deny_and_warn_and_can_disable_source_maps():
    pol = load_policy(REPO_ROOT / "tests" / "fixtures" / "cognitive_v2.md")
    assert isinstance(pol, CognitivePolicy)
    custom = YoursIPHygieneConfig(
        copyleft_deny=("GPL-3.0-only",),
        copyleft_warn=("MPL-2.0",),
        check_source_maps=False,
    )
    result = yours.scan_paths(
        [YOURS_FIXTURES / "package-lock.json", YOURS_FIXTURES / "sourcemaps" / "vite.config.ts"],
        custom,
    )
    found = by_package(result)
    assert found["gpl-lib"] == YOURS_RULE_COPYLEFT_DENY
    assert "agpl-lib" not in found  # not in this policy's deny list
    assert "sspl-lib" not in found
    assert result.finding_counts["SOURCE_MAP"] == 0
    assert pol.yours_ip_hygiene.copyleft_deny == DEFAULT_COPYLEFT_DENY


def test_disabled_lane_returns_no_findings():
    disabled = YoursIPHygieneConfig(enabled=False)
    result = yours.scan_paths([YOURS_FIXTURES / "package-lock.json"], disabled)
    assert result.status == "DISABLED"
    assert result.findings == ()


def test_license_expression_and_alias_classification():
    assert yours.classify_license("MIT") == (None, "MIT")
    assert yours.classify_license("GPL-3.0") == (YOURS_RULE_COPYLEFT_DENY, "GPL-3.0-only")
    assert yours.classify_license("GPL-3.0-or-later WITH Classpath-exception-2.0") == (
        YOURS_RULE_COPYLEFT_DENY,
        "GPL-3.0-or-later",
    )
    assert yours.classify_license("MIT OR GPL-3.0-only") == (
        YOURS_RULE_COPYLEFT_DENY,
        "GPL-3.0-only",
    )
    assert yours.classify_license("MIT AND GPL-3.0-only")[0] == YOURS_RULE_COPYLEFT_DENY
    assert yours.classify_license("LGPL-3.0-or-later")[0] == YOURS_RULE_COPYLEFT_WARN
    assert yours.classify_license("")[0] == YOURS_RULE_UNKNOWN_LICENSE
    assert yours.classify_license("Proprietary")[0] == YOURS_RULE_UNKNOWN_LICENSE
    assert yours.classify_license("Ruby") == (None, "Ruby")
    assert yours.classify_license("ruby") == (None, "Ruby")
    assert yours.classify_license("Commercial") == (None, "Commercial")
    assert yours.classify_license("Apache License (2.0)") == (None, "Apache-2.0")
    assert yours.classify_license("(LGPL-3.0-only) OR (Commercial)") == (
        YOURS_RULE_COPYLEFT_WARN,
        "LGPL-3.0-only",
    )
    assert yours.classify_license("(Commercial) OR (LGPL-3.0-only)") == (
        YOURS_RULE_COPYLEFT_WARN,
        "LGPL-3.0-only",
    )
    assert yours.classify_license("(Ruby) OR (BSD-2-Clause)")[0] is None
    # Registry text is untrusted: only an exact known name or id becomes canonical,
    # and anything attached to it stays unknown without being echoed.
    for raw in (
        "Apache License (2.0) trailing",
        "Apache License (2.0); import os",
        "MIT; import os",
        "Apache License (2.0)\n<script>",
        "PRIVATE-REGISTRY-TOKEN",
    ):
        rule, spdx_id = yours.classify_license(raw)
        assert rule == YOURS_RULE_UNKNOWN_LICENSE
        assert spdx_id == "UNKNOWN"


def test_registry_license_fixture_classifies_names_and_dual_licenses():
    result = yours.scan_paths([], sbom_paths=[LICENSE_FIXTURES / "registry-licenses.cdx.json"])
    found = {f.package_name: (f.rule_id, f.spdx_id) for f in result.findings}
    assert "gem-ruby" not in found
    assert "gem-ruby-lower" not in found
    assert "gem-apache-name" not in found
    assert "gem-commercial" not in found
    assert "gem-ruby-or-bsd" not in found
    assert found["gem-lgpl-or-commercial"] == (YOURS_RULE_COPYLEFT_WARN, "LGPL-3.0-only")
    assert found["gem-mit-or-gpl"] == (YOURS_RULE_COPYLEFT_DENY, "GPL-3.0-or-later")
    assert found["gem-untrusted-name"] == (YOURS_RULE_UNKNOWN_LICENSE, "UNKNOWN")
    assert found["gem-missing"] == (YOURS_RULE_UNKNOWN_LICENSE, "UNKNOWN")
    receipt = json.dumps(result.to_receipt())
    assert "PRIVATE-TOKEN-123" not in receipt
    assert "Apache License (2.0)" not in receipt


def test_manifests_without_license_metadata_do_not_emit_unknown_noise(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("requests==2.31.0\nPyYAML==6.0.2\n", encoding="utf-8")
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        '[project]\nname = "demo"\ndependencies = ["PyYAML>=6"]\n', encoding="utf-8"
    )
    result = yours.scan_paths([requirements, pyproject])
    assert result.manifests_scanned == 2
    assert result.findings == ()


def test_deeply_nested_lockfile_yaml_fails_cleanly(tmp_path):
    nested = "[" * 200 + "1" + "]" * 200
    lockfile = tmp_path / "pnpm-lock.yaml"
    lockfile.write_text(f"packages:\n  /pkg@1.0.0:\n    license: MIT\n    extra: {nested}\n", encoding="utf-8")
    assert yours.scan_file(lockfile) == ()


def test_finding_fields_are_bounded_in_length():
    base = dict(
        rule_id=YOURS_RULE_COPYLEFT_DENY,
        severity="HIGH",
        deal_consequence_tag="IP_CHAIN_OF_TITLE_CONTAMINATION",
    )
    with pytest.raises(ValueError):
        YoursFinding(manifest_path="a" * (MAX_MANIFEST_PATH_CHARS + 1), **base)
    with pytest.raises(ValueError):
        YoursFinding(
            manifest_path="package-lock.json",
            package_name="p" * (MAX_PACKAGE_NAME_CHARS + 1),
            **base,
        )
    with pytest.raises(ValueError):
        YoursFinding(
            manifest_path="package-lock.json",
            package_name="pkg",
            package_version="v" * (MAX_PACKAGE_VERSION_CHARS + 1),
            **base,
        )
    assert len(
        YoursFinding(
            manifest_path="a" * MAX_MANIFEST_PATH_CHARS,
            package_name="p" * MAX_PACKAGE_NAME_CHARS,
            package_version="v" * MAX_PACKAGE_VERSION_CHARS,
            **base,
        ).manifest_path
    ) == MAX_MANIFEST_PATH_CHARS


def test_lane_drops_overlong_package_fields_instead_of_exporting_them(tmp_path):
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/denied": {
                        "version": "1.0.0",
                        "license": "AGPL-3.0-only",
                    }
                },
            }
        ).replace("denied", "d" * (MAX_PACKAGE_NAME_CHARS + 10)),
        encoding="utf-8",
    )
    findings = yours.scan_file(lockfile)
    assert findings and findings[0].rule_id == YOURS_RULE_COPYLEFT_DENY
    assert findings[0].package_name is None


def test_lane_imports_no_network_or_llm_modules():
    source = REPO_ROOT / "src" / "firmsafe" / "lanes" / "yours.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            roots.add((node.module or "").split(".")[0])
    forbidden = {"urllib", "http", "socket", "requests", "httpx", "openai", "anthropic", "boto3"}
    assert not (roots & forbidden)


def test_lane_functions_do_not_open_sockets():
    # The autouse conftest fixture turns any socket attempt into an error.
    result = yours.scan_repository(YOURS_FIXTURES)
    assert result.findings
