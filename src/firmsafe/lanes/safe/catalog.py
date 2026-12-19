"""Loader for the structured, original-language compliance control catalog."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from firmsafe.rules import load_rule_yaml, load_yaml_path

CATALOG_FILENAME = "crosswalk_v02.yaml"


@dataclass(frozen=True, slots=True)
class Control:
    control_id: str
    signal_category: str
    description: str
    deal_consequence_tag: str
    framework_clauses: tuple[str, ...]
    triage_patterns: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.control_id, str) or not self.control_id.strip():
            raise ValueError("control_id is required")
        if not isinstance(self.signal_category, str) or not self.signal_category.strip():
            raise ValueError("signal_category is required")
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError("description is required")
        if not isinstance(self.deal_consequence_tag, str) or not self.deal_consequence_tag.strip():
            raise ValueError("deal_consequence_tag is required")
        if not isinstance(self.framework_clauses, tuple) or not self.framework_clauses:
            raise ValueError("framework_clauses are required")
        for clause in self.framework_clauses:
            if not isinstance(clause, str) or ":" not in clause:
                raise ValueError("each framework clause needs a framework prefix")
        if not isinstance(self.triage_patterns, tuple):
            raise ValueError("triage_patterns must be a tuple")


@dataclass(frozen=True, slots=True)
class ControlCatalog:
    controls: tuple[Control, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.controls, tuple) or not self.controls:
            raise ValueError("catalog must contain controls")
        seen: set[str] = set()
        for control in self.controls:
            if not isinstance(control, Control):
                raise ValueError("catalog entries must be Control values")
            if control.control_id in seen:
                raise ValueError("duplicate control_id in catalog")
            seen.add(control.control_id)

    def get(self, control_id: str) -> Control | None:
        for control in self.controls:
            if control.control_id == control_id:
                return control
        return None

    def require(self, control_id: str) -> Control:
        control = self.get(control_id)
        if control is None:
            raise KeyError("unknown control")
        return control

    def __contains__(self, control_id: object) -> bool:
        return isinstance(control_id, str) and self.get(control_id) is not None

    def __len__(self) -> int:
        return len(self.controls)

    def __iter__(self):
        return iter(self.controls)


def _parse_catalog(data: dict[str, Any]) -> ControlCatalog:
    raw_controls = data.get("controls")
    if not isinstance(raw_controls, list):
        raise ValueError("catalog controls must be a list")
    controls: list[Control] = []
    for item in raw_controls:
        if not isinstance(item, dict):
            raise ValueError("catalog control must be a mapping")
        control_id = item.get("control_id")
        signal_category = item.get("signal_category")
        description = item.get("description")
        deal_tag = item.get("deal_consequence_tag")
        clauses_raw = item.get("framework_clauses")
        patterns_raw = item.get("triage_patterns", [])
        if not isinstance(clauses_raw, list) or not all(
            isinstance(clause, str) for clause in clauses_raw
        ):
            raise ValueError("framework_clauses must be a list of strings")
        if not isinstance(patterns_raw, list) or not all(
            isinstance(pattern, str) for pattern in patterns_raw
        ):
            raise ValueError("triage_patterns must be a list of strings")
        controls.append(
            Control(
                control_id=control_id,
                signal_category=signal_category,
                description=description,
                deal_consequence_tag=deal_tag,
                framework_clauses=tuple(clauses_raw),
                triage_patterns=tuple(patterns_raw),
            )
        )
    return ControlCatalog(controls=tuple(controls))


@lru_cache(maxsize=4)
def load_catalog_from_file(path: str) -> ControlCatalog:
    return _parse_catalog(load_yaml_path(path))


def load_catalog(path: str | Path | None = None) -> ControlCatalog:
    """Load the control catalog from the package (or an explicit local file)."""
    if path is not None:
        return load_catalog_from_file(str(Path(path).resolve()))
    return _parse_catalog(load_rule_yaml(CATALOG_FILENAME))


__all__ = [
    "CATALOG_FILENAME",
    "Control",
    "ControlCatalog",
    "load_catalog",
]
