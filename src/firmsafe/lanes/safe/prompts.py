"""Strict JSON prompt templates for the safe compliance lane.

The prompts describe only the original, code-observable catalog entries. No
standard text is copied into a prompt.
"""

from __future__ import annotations

from typing import Iterable

from firmsafe.lanes.safe.catalog import ControlCatalog
from firmsafe.security.sanitizer import SanitizedDiff

MAX_CONTEXT_NOTES_CHARS = 2000

RESPONSE_SCHEMA_TEXT = """{
  "findings": [
    {
      "control_id": "FS-...",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "confidence": 0.0,
      "file_path": "path/from/input",
      "new_line": 1,
      "rationale": "short explanation without code snippets",
      "remediation_hint": "short remediation without code snippets"
    }
  ]
}"""


def build_system_prompt(catalog: ControlCatalog) -> str:
    lines = [
        "You review sanitized code diffs for compliance drift signals.",
        "Return only a JSON object matching this schema:",
        RESPONSE_SCHEMA_TEXT,
        "",
        "Rules:",
        "- Use only a control_id from the catalog below.",
        "- file_path must exactly match a File path in the input.",
        "- new_line must be a line coordinate shown as [L<n>] or [OLD L<n>] in that file's diff.",
        "- confidence is a number from 0 to 1; omit findings below 0.75.",
        "- Do not repeat secrets, long code snippets, or copied standard text.",
        "- Return an empty findings list when nothing applies.",
        "",
        "Control catalog:",
    ]
    for control in catalog.controls:
        lines.append(
            f"- {control.control_id} ({control.signal_category}): {control.description}"
        )
    return "\n".join(lines)


def build_user_prompt(
    files: Iterable[SanitizedDiff],
    *,
    context_notes: str = "",
) -> str:
    parts: list[str] = []
    notes = context_notes[:MAX_CONTEXT_NOTES_CHARS].strip()
    if notes:
        parts.append("Repository context:")
        parts.append(notes)
        parts.append("")
    for sanitized in files:
        parts.append(f"File: {sanitized.path}")
        parts.append(sanitized.text)
        parts.append("")
    parts.append("Return the JSON object now.")
    return "\n".join(parts)


def build_prompts(
    files: Iterable[SanitizedDiff],
    catalog: ControlCatalog,
    *,
    context_notes: str = "",
) -> tuple[str, str]:
    return (
        build_system_prompt(catalog),
        build_user_prompt(files, context_notes=context_notes),
    )


__all__ = [
    "MAX_CONTEXT_NOTES_CHARS",
    "RESPONSE_SCHEMA_TEXT",
    "build_prompts",
    "build_system_prompt",
    "build_user_prompt",
]
