"""Zero-egress browser viewer package.

Exposes the verified receipt loader, synthetic demo presets, and the HTML
renderer for the self-contained viewer shell.
"""

from __future__ import annotations

from firmsafe.viewer.demo_presets import (
    DEMO_PRESETS,
    build_demo_bundle,
    build_demo_receipts,
    build_empty_shell_bundle,
    demo_receipt_files,
)
from firmsafe.viewer.loader import (
    BENCHMARK_REFERENCE,
    BUNDLE_VERSION,
    DEFAULT_REPORT_TITLE,
    MAX_RECEIPTS_PER_DIRECTORY,
    MAX_RECEIPT_BYTES,
    NOT_IN_SCHEMA_V01,
    ViewerLoadError,
    ViewerVerificationError,
    build_crosswalk_catalog,
    bundle_from_raw_receipts,
    load_bundle,
    normalize_receipt,
)
from firmsafe.viewer.renderer import (
    MAX_TITLE_LENGTH,
    ViewerRenderError,
    build_standalone_html,
    compute_csp_sha256_b64,
    escape_html_text,
    escape_json_for_html_script,
    render_dashboard,
    serialize_safe_html_json,
    truncate_title,
    validate_bundle,
    write_dashboard_html,
    write_html_output,
)

# Convenient aliases for callers that describe the operation as loading receipts.
load_viewer_bundle = load_bundle

__all__ = [
    "BENCHMARK_REFERENCE",
    "BUNDLE_VERSION",
    "DEFAULT_REPORT_TITLE",
    "DEMO_PRESETS",
    "MAX_RECEIPTS_PER_DIRECTORY",
    "MAX_RECEIPT_BYTES",
    "MAX_TITLE_LENGTH",
    "NOT_IN_SCHEMA_V01",
    "ViewerLoadError",
    "ViewerRenderError",
    "ViewerVerificationError",
    "build_crosswalk_catalog",
    "build_demo_bundle",
    "build_demo_receipts",
    "build_empty_shell_bundle",
    "build_standalone_html",
    "bundle_from_raw_receipts",
    "compute_csp_sha256_b64",
    "demo_receipt_files",
    "escape_html_text",
    "escape_json_for_html_script",
    "load_bundle",
    "load_viewer_bundle",
    "normalize_receipt",
    "render_dashboard",
    "serialize_safe_html_json",
    "truncate_title",
    "validate_bundle",
    "write_dashboard_html",
    "write_html_output",
]
