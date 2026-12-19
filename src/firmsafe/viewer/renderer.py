"""Render a verified viewer bundle into one zero-egress HTML document.

The page is offline by construction. The Content-Security-Policy meta tag is
the first child of ``<head>``, the only executable script is allowed by the
exact base64 SHA-256 digest of its text, and the bundle JSON cannot close its
inert data script block. This module uses only the Python standard library.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import math
import os
import re
import sys
import tempfile
from importlib import resources
from pathlib import Path
from typing import Any, TextIO

BUNDLE_VERSION = "0.2.0"
DEFAULT_REPORT_TITLE = "FirmSafe Verification & Governance Report"
MAX_TITLE_LENGTH = 120
MAX_BUNDLE_DEPTH = 64

_SERIALIZE_ERROR = "viewer bundle could not be serialized"
_WRITE_ERROR = "viewer HTML could not be written"
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")

REQUIRED_BUNDLE_KEYS = frozenset(
    {
        "bundle_version",
        "rendered_at_utc",
        "report_title",
        "is_demo",
        "demo_preset",
        "show_benchmark_overlay",
        "benchmark_reference",
        "crosswalk_catalog",
        "receipts",
    }
)
REQUIRED_RECEIPT_KEYS = frozenset(
    {
        "receipt_index",
        "sha256",
        "verifier_version",
        "source_filename",
        "canonical_json",
        "normalized",
    }
)

_PLACEHOLDER_PATTERN = re.compile(
    r"/\*__INLINE_VIEWER_CSS__\*/"
    r"|__CSP_SCRIPT_SHA256__"
    r"|__REPORT_TITLE_TEXT__"
    r"|__INLINE_BUNDLE_JSON__"
    r"|__INLINE_VIEWER_JS__"
)


class ViewerRenderError(ValueError):
    """Raised when the renderer is not given a loader-shaped viewer bundle."""


def escape_json_for_html_script(payload: Any) -> str:
    """Serialize JSON safely for embedding inside a data script element."""
    try:
        raw = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError, RecursionError):
        raise ViewerRenderError(_SERIALIZE_ERROR) from None
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


# Name used by section 4.2 of the viewer design document.
serialize_safe_html_json = escape_json_for_html_script


def compute_csp_sha256_b64(script_content: str) -> str:
    """Return the W3C CSP Level 3 base64 sha256 digest of exact UTF-8 text."""
    digest = hashlib.sha256(script_content.encode("utf-8")).digest()
    return base64.b64encode(digest).decode("ascii")


def escape_html_text(text: str) -> str:
    """Escape a plain-text value for insertion into HTML text or attributes."""
    return html.escape(text, quote=True)


_escape_html_text = escape_html_text


def truncate_title(title: str) -> str:
    """Return at most :data:`MAX_TITLE_LENGTH` plain-text title characters."""
    return title[:MAX_TITLE_LENGTH]


def _validate_json_structure(root: Any) -> None:
    """Check JSON types, object keys and nesting depth without recursion."""
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        value, depth = stack.pop()
        if depth > MAX_BUNDLE_DEPTH:
            raise ViewerRenderError("viewer bundle JSON nesting is too deep")
        if value is None or isinstance(value, (bool, int, str)):
            continue
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ViewerRenderError("viewer bundle contains a non-finite number")
            continue
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ViewerRenderError("viewer bundle JSON object keys must be strings")
                stack.append((item, depth + 1))
            continue
        if isinstance(value, list):
            for item in value:
                stack.append((item, depth + 1))
            continue
        raise ViewerRenderError("viewer bundle contains a value that is not JSON")


def validate_bundle(bundle: Any) -> None:
    """Refuse anything that is not a bundle shaped by the viewer loader."""
    if not isinstance(bundle, dict):
        raise ViewerRenderError("viewer bundle must be a JSON object")
    if not REQUIRED_BUNDLE_KEYS.issubset(bundle):
        raise ViewerRenderError("viewer bundle is missing required keys")
    if bundle["bundle_version"] != BUNDLE_VERSION:
        raise ViewerRenderError("viewer bundle version is not supported")
    if not isinstance(bundle["rendered_at_utc"], str) or not bundle["rendered_at_utc"]:
        raise ViewerRenderError("viewer bundle rendered_at_utc must be text")
    if not isinstance(bundle["report_title"], str):
        raise ViewerRenderError("viewer bundle report_title must be text")
    if not isinstance(bundle["is_demo"], bool):
        raise ViewerRenderError("viewer bundle is_demo must be a boolean")
    if bundle["demo_preset"] is not None and not isinstance(bundle["demo_preset"], str):
        raise ViewerRenderError("viewer bundle demo_preset must be text or null")
    if not isinstance(bundle["show_benchmark_overlay"], bool):
        raise ViewerRenderError("viewer bundle show_benchmark_overlay must be a boolean")
    if not isinstance(bundle["benchmark_reference"], dict):
        raise ViewerRenderError("viewer bundle benchmark_reference must be an object")
    if not isinstance(bundle["crosswalk_catalog"], dict):
        raise ViewerRenderError("viewer bundle crosswalk_catalog must be an object")
    receipts = bundle["receipts"]
    if not isinstance(receipts, list):
        raise ViewerRenderError("viewer bundle receipts must be a list")
    for receipt in receipts:
        if not isinstance(receipt, dict):
            raise ViewerRenderError("viewer bundle receipt must be an object")
        if not REQUIRED_RECEIPT_KEYS.issubset(receipt):
            raise ViewerRenderError("viewer bundle receipt is missing required keys")
        if not isinstance(receipt["receipt_index"], int) or isinstance(
            receipt["receipt_index"], bool
        ):
            raise ViewerRenderError("viewer bundle receipt_index must be an integer")
        digest = receipt["sha256"]
        if not isinstance(digest, str) or _SHA256_HEX_RE.fullmatch(digest) is None:
            raise ViewerRenderError(
                "viewer bundle receipt sha256 must be 64 lowercase hex characters"
            )
        if not isinstance(receipt["verifier_version"], str) or not receipt["verifier_version"]:
            raise ViewerRenderError("viewer bundle verifier_version must be text")
        if not isinstance(receipt["source_filename"], str) or not receipt["source_filename"]:
            raise ViewerRenderError("viewer bundle source_filename must be text")
        if not isinstance(receipt["canonical_json"], str):
            raise ViewerRenderError("viewer bundle canonical_json must be text")
        if not isinstance(receipt["normalized"], dict):
            raise ViewerRenderError("viewer bundle normalized must be an object")
    _validate_json_structure(bundle)


def _load_assets() -> tuple[str, str, str]:
    assets = resources.files("firmsafe.viewer").joinpath("assets")
    template_html = assets.joinpath("template.html").read_text(encoding="utf-8")
    viewer_css = assets.joinpath("viewer.css").read_text(encoding="utf-8")
    viewer_js = assets.joinpath("viewer.js").read_text(encoding="utf-8")
    return template_html, viewer_css, viewer_js


def strip_asset_lines(text: str) -> str:
    """Strip leading indentation, blank lines and whole-line comments.

    Block comments are tracked across lines so a line that starts with ``*``
    is removed only while inside a ``/* ... */`` comment. CSS universal
    selectors and other lines beginning with ``*`` are kept.
    """
    kept: list[str] = []
    in_block_comment = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if in_block_comment:
            if "*/" in stripped:
                in_block_comment = False
                remainder = stripped.split("*/", 1)[1].strip()
                if remainder:
                    kept.append(remainder)
            continue
        if stripped.startswith("//"):
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped:
                in_block_comment = True
            else:
                remainder = stripped.split("*/", 1)[1].strip()
                if remainder:
                    kept.append(remainder)
            continue
        if stripped.startswith("*/"):
            continue
        kept.append(line.lstrip())
    return "\n".join(kept) + ("\n" if kept else "")


def build_standalone_html(bundle: dict[str, Any]) -> str:
    """Assemble the single-file zero-egress HTML dashboard."""
    validate_bundle(bundle)
    template_html, viewer_css, viewer_js = _load_assets()
    viewer_css = strip_asset_lines(viewer_css)
    viewer_js = strip_asset_lines(viewer_js)
    safe_bundle_json = escape_json_for_html_script(bundle)
    script_hash_b64 = compute_csp_sha256_b64(viewer_js)
    title_text = escape_html_text(truncate_title(bundle["report_title"]))

    replacements = {
        "__CSP_SCRIPT_SHA256__": f"sha256-{script_hash_b64}",
        "__REPORT_TITLE_TEXT__": title_text,
        "/*__INLINE_VIEWER_CSS__*/": viewer_css,
        "__INLINE_BUNDLE_JSON__": safe_bundle_json,
        "__INLINE_VIEWER_JS__": viewer_js,
    }
    return _PLACEHOLDER_PATTERN.sub(lambda match: replacements[match.group(0)], template_html)


def write_html_output(
    html_text: str,
    output: str | Path,
    *,
    stream: TextIO | None = None,
) -> None:
    """Write rendered HTML to a path, or to stdout when output is ``-``."""
    if str(output) == "-":
        target = stream if stream is not None else sys.stdout
        try:
            target.write(html_text)
            target.flush()
        except OSError:
            raise ViewerRenderError(_WRITE_ERROR) from None
        return

    target_path = Path(output)
    try:
        is_symlink = target_path.is_symlink()
    except OSError:
        raise ViewerRenderError(_WRITE_ERROR) from None
    if is_symlink:
        raise ViewerRenderError("viewer output path must not be a symbolic link")

    temp_path: Path | None = None
    fd = -1
    try:
        fd, temp_name = tempfile.mkstemp(
            dir=target_path.parent,
            prefix=f".{target_path.name}.",
            suffix=".tmp",
        )
        temp_path = Path(temp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                fd = -1
                handle.write(html_text)
                handle.flush()
            os.replace(temp_path, target_path)
            temp_path = None
        finally:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if temp_path is not None:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass
    except OSError:
        raise ViewerRenderError(_WRITE_ERROR) from None


def render_dashboard(
    bundle: dict[str, Any],
    output: str | Path | None = None,
    *,
    stream: TextIO | None = None,
) -> str:
    """Build HTML from a bundle, optionally write it, and return the HTML."""
    html_text = build_standalone_html(bundle)
    if output is not None:
        write_html_output(html_text, output, stream=stream)
    return html_text


def write_dashboard_html(
    bundle: dict[str, Any],
    output: str | Path,
    *,
    stream: TextIO | None = None,
) -> str:
    """Build HTML from a bundle and write it to a path or stdout (``-``)."""
    return render_dashboard(bundle, output, stream=stream)


__all__ = [
    "BUNDLE_VERSION",
    "DEFAULT_REPORT_TITLE",
    "MAX_TITLE_LENGTH",
    "ViewerRenderError",
    "build_standalone_html",
    "compute_csp_sha256_b64",
    "escape_html_text",
    "escape_json_for_html_script",
    "render_dashboard",
    "serialize_safe_html_json",
    "strip_asset_lines",
    "truncate_title",
    "validate_bundle",
    "write_dashboard_html",
    "write_html_output",
]
