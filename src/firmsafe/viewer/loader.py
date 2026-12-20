"""Load, verify and normalize receipt files for the zero-egress viewer.

Every input is passed through :func:`firmsafe.verify_export.verify_json_bytes`
before its parsed content is used. Verification failures exit with code 2
(``EXIT_VERIFY_FAIL``); configuration and input errors exit with code 3
(``EXIT_CONFIG_ERROR``). Verification failures are re-raised with only the
fixed rule ID and sanitized structural path; no value from a receipt is ever
included in an error.

Receipt files are capped at 16 MiB (``MAX_RECEIPT_BYTES``) and a directory
scan accepts at most 256 non-symlink ``*.json`` receipts
(``MAX_RECEIPTS_PER_DIRECTORY``). Symbolic links inside directory scans are
skipped.

Schema 0.1.0 receipts are normalized into the same lane shape as 0.2.0
receipts. The original bytes are kept as text in ``canonical_json`` so the
browser can check the SHA-256 digest again without re-serializing numbers.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Sequence

from firmsafe.lanes.safe.catalog import ControlCatalog, load_catalog
from firmsafe.models import EXIT_CONFIG_ERROR, EXIT_VERIFY_FAIL, PolicyConfigError
from firmsafe.verify_export import (
    PRIVACY_POLICY_KEYS,
    REPO_OVERVIEW_KEYS,
    ROOT_KEYS,
    SCHEMA_VERSION,
    SCHEMA_VERSION_V2,
    V2_LANES_KEYS,
    V2_OVERSIGHT_KEYS,
    V2_PRIVACY_POLICY_KEYS,
    V2_ROOT_KEYS,
    V2_SAFE_KEYS,
    V2_YOURS_KEYS,
    VERIFIER_VERSION,
    VerificationFailure,
    verify_json_bytes,
)

BUNDLE_VERSION = "0.2.0"
DEFAULT_REPORT_TITLE = "FirmSafe Verification & Governance Report"
NOT_IN_SCHEMA_V01 = "NOT_IN_SCHEMA_V01"
MAX_RECEIPT_BYTES = 16 * 1024 * 1024
MAX_RECEIPTS_PER_DIRECTORY = 256

# Fixed reference numbers from section 5 of the viewer design document.
BENCHMARK_REFERENCE: dict[str, Any] = {
    "corpus_repos": 4,
    "corpus_merged_prs": 5294,
    "reported_modules": 19,
    "weighted_zero_comment_rate": 0.108,
    "median_module_zero_comment_rate": 0.083,
}


class ViewerLoadError(PolicyConfigError):
    """A configuration or input error while loading viewer receipts (exit 3)."""

    exit_code = EXIT_CONFIG_ERROR

    def __init__(
        self,
        message: str,
        *,
        rule: str | None = None,
        path: str | None = None,
    ) -> None:
        self.rule = rule
        self.path = path
        super().__init__(message)


class ViewerVerificationError(ViewerLoadError, VerificationFailure):
    """A receipt failed the mandatory pre-render verifier gate (exit code 2).

    It is both a viewer load error and a :class:`VerificationFailure` carrying
    only ``rule`` and ``path``. Its exit code is ``EXIT_VERIFY_FAIL`` (2),
    while configuration errors stay at ``EXIT_CONFIG_ERROR`` (3).
    """

    exit_code = EXIT_VERIFY_FAIL

    def __init__(self, failure: VerificationFailure) -> None:
        VerificationFailure.__init__(self, failure.rule, failure.path)


def _has_keys(value: object, keys: frozenset[str]) -> bool:
    return isinstance(value, dict) and keys <= value.keys()


def normalize_receipt(parsed: dict[str, Any]) -> dict[str, Any]:
    """Return the normalized lane-shaped receipt for schema 0.1.0 or 0.2.0.

    Intended for verified receipt documents. Incomplete input is refused with a
    fixed :class:`ViewerLoadError` message that never echoes receipt values.
    """
    if not isinstance(parsed, dict):
        raise ViewerLoadError("receipt root must be a JSON object")
    version = parsed.get("schema_version")
    if version == SCHEMA_VERSION_V2:
        if (
            not _has_keys(parsed, V2_ROOT_KEYS)
            or not _has_keys(parsed.get("privacy_policy"), V2_PRIVACY_POLICY_KEYS)
            or not _has_keys(parsed.get("lanes"), V2_LANES_KEYS)
            or not _has_keys(parsed["lanes"].get("safe_compliance"), V2_SAFE_KEYS)
            or not _has_keys(parsed["lanes"].get("yours_ip_hygiene"), V2_YOURS_KEYS)
            or not _has_keys(parsed["lanes"].get("oversight"), V2_OVERSIGHT_KEYS)
        ):
            raise ViewerLoadError("receipt is not a complete schema 0.2.0 receipt")
        return copy.deepcopy(parsed)
    if version != SCHEMA_VERSION:
        # The verifier already rejects unknown versions; keep this defensive.
        raise ViewerLoadError("receipt schema version is not supported")
    if (
        not _has_keys(parsed, ROOT_KEYS)
        or not _has_keys(parsed.get("privacy_policy"), PRIVACY_POLICY_KEYS)
        or not _has_keys(parsed.get("repo_overview"), REPO_OVERVIEW_KEYS)
        or not isinstance(parsed.get("critical_path_modules"), list)
    ):
        raise ViewerLoadError("receipt is not a complete schema 0.1.0 receipt")
    return _normalize_v01(parsed)


def _normalize_v01(parsed: dict[str, Any]) -> dict[str, Any]:
    privacy = parsed["privacy_policy"]
    overview = parsed["repo_overview"]
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": parsed["generated_at_utc"],
        "scanner_version": None,
        "vcs_provider": None,
        "run_type": None,
        "mode": "internal",
        "policy_mode": parsed["policy_mode"],
        "policy_sha256": None,
        "frameworks_active": [],
        "privacy_policy": {
            "source_code_persisted": False,
            "llm_egress_target": "none",
            "min_contributors_k": privacy["min_contributors_k"],
            "min_large_prs_n": privacy["min_large_prs_n"],
            "contributor_window_days": privacy["contributor_window_days"],
        },
        "lanes": {
            "safe_compliance": {
                "status": NOT_IN_SCHEMA_V01,
                "files_triaged": 0,
                "files_evaluated_by_llm": 0,
                "llm_calls_made": 0,
                "finding_counts": {
                    "CRITICAL": 0,
                    "HIGH": 0,
                    "MEDIUM": 0,
                    "LOW": 0,
                },
                "findings": [],
            },
            "yours_ip_hygiene": {
                "status": NOT_IN_SCHEMA_V01,
                "manifests_scanned": 0,
                "sbom_used": False,
                "finding_counts": {
                    "COPYLEFT_DENY": 0,
                    "COPYLEFT_WARN": 0,
                    "UNKNOWN_LICENSE": 0,
                    "SOURCE_MAP": 0,
                },
                "findings": [],
            },
            "oversight": {
                "status": "COMPLETED",
                "window_days": parsed["window_days"],
                "repo_overview": copy.deepcopy(overview),
                "critical_path_modules": copy.deepcopy(parsed["critical_path_modules"]),
                "diligence_continuity": None,
            },
        },
    }


def _catalog_entry(control: Any) -> dict[str, Any]:
    frameworks: dict[str, list[str]] = {}
    for clause in control.framework_clauses:
        framework, separator, citation = clause.partition(":")
        if not separator:
            framework, citation = clause, ""
        citations = frameworks.setdefault(framework, [])
        if citation and citation not in citations:
            citations.append(citation)
    return {
        "title": control.description,
        "lane": "safe",
        "frameworks": frameworks,
        "auditor_context": (
            f"{control.description} Deal consequence tag: {control.deal_consequence_tag}."
        ),
    }


@lru_cache(maxsize=1)
def _cached_crosswalk_catalog() -> dict[str, dict[str, Any]]:
    catalog: ControlCatalog = load_catalog()
    return {control.control_id: _catalog_entry(control) for control in catalog}


def build_crosswalk_catalog() -> dict[str, dict[str, Any]]:
    """Hydrate the embedded control catalog from crosswalk_v02.yaml."""
    return copy.deepcopy(_cached_crosswalk_catalog())


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _collect_paths(inputs: Sequence[str | Path]) -> list[Path]:
    if isinstance(inputs, (str, Path)):
        inputs = [inputs]
    given = list(inputs)
    if not given:
        raise ViewerLoadError("no receipt input paths were given")
    collected: list[Path] = []
    seen: set[Path] = set()

    def add(path: Path) -> None:
        try:
            key = path.resolve()
        except OSError:
            key = path.absolute()
        if key not in seen:
            seen.add(key)
            collected.append(path)

    for raw_input in given:
        path = Path(raw_input)
        try:
            is_dir = path.is_dir()
            is_file = path.is_file()
        except OSError:
            raise ViewerLoadError(f"receipt input could not be inspected: {path}") from None
        if is_dir:
            try:
                entries = sorted(path.iterdir(), key=lambda entry: entry.name)
            except OSError:
                raise ViewerLoadError(f"receipt directory could not be read: {path}") from None
            json_files: list[Path] = []
            for entry in entries:
                if not entry.name.endswith(".json"):
                    continue
                try:
                    if entry.is_symlink() or not entry.is_file():
                        continue
                except OSError:
                    raise ViewerLoadError(
                        f"receipt directory entry could not be inspected: {path}"
                    ) from None
                json_files.append(entry)
            if len(json_files) > MAX_RECEIPTS_PER_DIRECTORY:
                raise ViewerLoadError(
                    f"directory contains more than {MAX_RECEIPTS_PER_DIRECTORY} .json receipt files"
                )
            if not json_files:
                raise ViewerLoadError(f"no .json receipt files found in directory: {path}")
            for entry in json_files:
                add(entry)
        elif is_file:
            add(path)
        else:
            raise ViewerLoadError(f"receipt input path does not exist: {path}")

    if not collected:
        raise ViewerLoadError("no receipt files were found")
    return collected


def _verify_raw_receipt(source_filename: str, raw: bytes) -> dict[str, Any]:
    """Verify one raw receipt, then normalize it. Never echoes receipt values."""
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ViewerLoadError(
            f"receipt file exceeds the {MAX_RECEIPT_BYTES} byte size limit"
        )
    try:
        digest = verify_json_bytes(raw)
    except VerificationFailure as failure:
        raise ViewerVerificationError(failure) from None
    # The verifier has already accepted UTF-8 JSON without duplicate keys.
    canonical_json = raw.decode("utf-8")
    parsed = json.loads(canonical_json)
    return {
        "sha256": digest,
        "canonical_json": canonical_json,
        "normalized": normalize_receipt(parsed),
    }


def bundle_from_raw_receipts(
    raw_receipts: Iterable[tuple[str, bytes]],
    *,
    report_title: str | None = None,
    show_benchmark_overlay: bool = True,
    is_demo: bool = False,
    demo_preset: str | None = None,
    rendered_at_utc: str | None = None,
) -> dict[str, Any]:
    """Verify, normalize and assemble a viewer bundle from (filename, bytes)."""
    prepared: list[tuple[str, dict[str, Any]]] = []
    for source_filename, raw in raw_receipts:
        if not isinstance(source_filename, str) or not source_filename:
            raise ViewerLoadError("receipt source filename is invalid")
        if not isinstance(raw, (bytes, bytearray)):
            raise ViewerLoadError("receipt data must be bytes")
        prepared.append((source_filename, _verify_raw_receipt(source_filename, bytes(raw))))
    if not prepared:
        raise ViewerLoadError("no receipts were given")

    prepared.sort(
        key=lambda item: (
            item[1]["normalized"]["generated_at_utc"],
            item[0],
        )
    )

    receipts: list[dict[str, Any]] = []
    for index, (source_filename, receipt) in enumerate(prepared):
        receipts.append(
            {
                "receipt_index": index,
                "sha256": receipt["sha256"],
                "verifier_version": VERIFIER_VERSION,
                "source_filename": source_filename,
                "canonical_json": receipt["canonical_json"],
                "normalized": receipt["normalized"],
                "is_demo": bool(is_demo),
                "demo_preset": demo_preset if is_demo else None,
            }
        )

    return {
        "bundle_version": BUNDLE_VERSION,
        "rendered_at_utc": rendered_at_utc or _utc_now(),
        "report_title": report_title or DEFAULT_REPORT_TITLE,
        "is_demo": bool(is_demo),
        "demo_preset": demo_preset if is_demo else None,
        "show_benchmark_overlay": bool(show_benchmark_overlay),
        "benchmark_reference": copy.deepcopy(BENCHMARK_REFERENCE),
        "crosswalk_catalog": build_crosswalk_catalog(),
        "receipts": receipts,
    }


def _read_receipt_file(path: Path) -> bytes:
    limit = MAX_RECEIPT_BYTES
    try:
        with path.open("rb") as handle:
            raw = handle.read(limit + 1)
    except OSError:
        raise ViewerLoadError(f"receipt file could not be read: {path}") from None
    if len(raw) > limit:
        raise ViewerLoadError(
            f"receipt file exceeds the {limit} byte size limit"
        )
    return raw


def load_bundle(
    inputs: Sequence[str | Path] | str | Path,
    *,
    report_title: str | None = None,
    show_benchmark_overlay: bool = True,
    rendered_at_utc: str | None = None,
) -> dict[str, Any]:
    """Load receipt files or directories into one normalized viewer bundle.

    Directories are scanned non-recursively for ``*.json`` files, skipping
    symbolic links, and accept at most 256 receipts per directory
    (``MAX_RECEIPTS_PER_DIRECTORY``). A receipt file above 16 MiB
    (``MAX_RECEIPT_BYTES``) is refused before parsing with a fixed message.
    Every receipt is verified before its content is normalized or returned.
    """
    paths = _collect_paths(inputs)
    raw_receipts: list[tuple[str, bytes]] = []
    for path in paths:
        raw_receipts.append((path.name, _read_receipt_file(path)))
    return bundle_from_raw_receipts(
        raw_receipts,
        report_title=report_title,
        show_benchmark_overlay=show_benchmark_overlay,
        rendered_at_utc=rendered_at_utc,
    )


__all__ = [
    "BENCHMARK_REFERENCE",
    "BUNDLE_VERSION",
    "DEFAULT_REPORT_TITLE",
    "MAX_RECEIPTS_PER_DIRECTORY",
    "MAX_RECEIPT_BYTES",
    "NOT_IN_SCHEMA_V01",
    "ViewerLoadError",
    "ViewerVerificationError",
    "build_crosswalk_catalog",
    "bundle_from_raw_receipts",
    "load_bundle",
    "normalize_receipt",
]
