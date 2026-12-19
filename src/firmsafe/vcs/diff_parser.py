"""Deterministic unified-diff parser with exact line coordinates.

Every hunk header (``@@ -a,b +c,d @@``) is parsed with its old and new line
counts. Each added or context line is tagged with its right-hand (new file)
coordinate; each removed line keeps its left-hand (old file) coordinate. The
parser handles renames, new and deleted files, multiple hunks, multiple files
and the ``\\ No newline at end of file`` marker.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

LineKind = Literal["context", "added", "removed", "no_newline"]

_HUNK_RE = re.compile(
    r"^@@ -(\d{1,10})(?:,(\d{1,10}))? \+(\d{1,10})(?:,(\d{1,10}))? @@(.*)$"
)
_METADATA_PREFIXES = (
    "index ",
    "similarity index ",
    "dissimilarity index ",
    "old mode ",
    "new mode ",
    "new file mode ",
    "deleted file mode ",
    "copy from ",
    "copy to ",
)

HunkHeader = tuple[int, int, int, int, str]


@dataclass(frozen=True, slots=True)
class DiffLine:
    kind: LineKind
    old_line: int | None
    new_line: int | None
    content: str

    @property
    def marker(self) -> str:
        if self.kind == "added":
            return "+"
        if self.kind == "removed":
            return "-"
        if self.kind == "context":
            return " "
        return "\\"

    def annotated(self) -> str:
        """Render the line with its verified coordinate.

        Added and context lines use the right-hand (new file) coordinate. A
        removed line has no right-hand coordinate, so its left-hand coordinate
        is shown with an explicit ``OLD`` tag to avoid pretending it is a new
        line.
        """
        if self.kind == "no_newline":
            return self.marker + self.content
        if self.kind == "removed":
            return f"[OLD L{self.old_line}] -{self.content}"
        return f"[L{self.new_line}] {self.marker}{self.content}"


@dataclass(frozen=True, slots=True)
class Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    section: str
    lines: tuple[DiffLine, ...]


@dataclass(frozen=True, slots=True)
class FileDiff:
    old_path: str | None
    new_path: str | None
    status: str  # "added" | "removed" | "modified" | "renamed"
    hunks: tuple[Hunk, ...]
    is_binary: bool = False

    def __post_init__(self) -> None:
        if self.status not in ("added", "removed", "modified", "renamed"):
            raise ValueError("unknown file diff status")
        if not isinstance(self.hunks, tuple):
            raise ValueError("hunks must be a tuple")

    @property
    def path(self) -> str:
        """The path of the file after the change (or the old path on removal)."""
        path = self.new_path or self.old_path
        if not path:
            raise ValueError("a file diff must name at least one path")
        return path

    @property
    def coordinate_map(self) -> dict[int, DiffLine]:
        """Every right-hand line coordinate present in the diff's hunks."""
        coordinates: dict[int, DiffLine] = {}
        for hunk in self.hunks:
            for line in hunk.lines:
                if line.new_line is not None:
                    coordinates[line.new_line] = line
        return coordinates

    @property
    def added_lines(self) -> tuple[DiffLine, ...]:
        return tuple(
            line for hunk in self.hunks for line in hunk.lines if line.kind == "added"
        )

    def annotated_lines(self) -> list[str]:
        """All hunk lines rendered with their right-hand/old coordinates."""
        return [line.annotated() for hunk in self.hunks for line in hunk.lines]

    def annotated_text(self) -> str:
        return "\n".join(self.annotated_lines())


def _unquote_git_path(raw: str) -> str:
    """Decode a git C-style quoted path; unquoted paths are returned as-is."""
    text = raw.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        inner = text[1:-1]
        escapes = {
            "n": "\n",
            "t": "\t",
            "r": "\r",
            "\\": "\\",
            '"': '"',
            "a": "\a",
            "b": "\b",
            "f": "\f",
            "v": "\v",
        }
        out: list[str] = []
        index = 0
        while index < len(inner):
            char = inner[index]
            if char == "\\" and index + 1 < len(inner):
                nxt = inner[index + 1]
                if nxt in escapes:
                    out.append(escapes[nxt])
                    index += 2
                    continue
                if nxt in "01234567" and index + 3 < len(inner):
                    digits = inner[index + 1 : index + 4]
                    if all(d in "01234567" for d in digits):
                        out.append(chr(int(digits, 8)))
                        index += 4
                        continue
            out.append(char)
            index += 1
        return "".join(out)
    return text


def _strip_diff_prefix(path: str, prefix: str) -> str | None:
    path = _unquote_git_path(path)
    if path == "/dev/null":
        return None
    if path.startswith(prefix):
        return path[len(prefix) :]
    return path


def _quoted_token(text: str) -> tuple[str, str]:
    end = 1
    escaped = False
    while end < len(text):
        char = text[end]
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            end += 1
            break
        end += 1
    return text[:end], text[end:]


def _header_path(line: str, prefix: str) -> str | None:
    """Extract a path from a ``--- a/x`` / ``+++ b/x`` header line."""
    stripped = line[4:] if line[:4] in ("--- ", "+++ ") else line
    if stripped.startswith('"'):
        raw, _rest = _quoted_token(stripped)
    else:
        # Git may append a tab after a path containing spaces; otherwise the
        # whole remainder is the path (spaces in names are valid).
        raw = stripped.split("\t", 1)[0].rstrip("\r\n")
    return _strip_diff_prefix(raw, prefix)


def _split_diff_git_paths(rest: str) -> tuple[str | None, str | None]:
    """Split the two paths of ``diff --git a/... b/...``."""
    text = rest.strip()
    if text.startswith('"'):
        old_raw, remainder = _quoted_token(text)
        remainder = remainder.strip()
        if remainder.startswith('"'):
            new_raw, _rest = _quoted_token(remainder)
        else:
            new_raw = remainder
        return _strip_diff_prefix(old_raw, "a/"), _strip_diff_prefix(new_raw, "b/")
    if " b/" in text:
        old_raw, new_raw = text.rsplit(" b/", 1)
        return _strip_diff_prefix(old_raw, "a/"), _strip_diff_prefix("b/" + new_raw, "b/")
    parts = text.split(" ", 1)
    if len(parts) != 2:
        return None, None
    return _strip_diff_prefix(parts[0], "a/"), _strip_diff_prefix(parts[1], "b/")


def _parse_hunk_header(line: str) -> HunkHeader | None:
    match = _HUNK_RE.match(line)
    if not match:
        return None
    groups = match.groups()[:4]
    if any(group is not None and len(group) > 10 for group in groups):
        return None
    old_start = int(match.group(1))
    old_count = int(match.group(2)) if match.group(2) is not None else 1
    new_start = int(match.group(3))
    new_count = int(match.group(4)) if match.group(4) is not None else 1
    section = match.group(5).strip()
    return old_start, old_count, new_start, new_count, section


def _body_usage(body: list[str]) -> tuple[int, int]:
    old_used = 0
    new_used = 0
    for raw in body:
        text = raw.rstrip("\r\n")
        if text.startswith("\\"):
            continue
        if text.startswith(" ") or text == "":
            old_used += 1
            new_used += 1
        elif text.startswith("+"):
            new_used += 1
        elif text.startswith("-"):
            old_used += 1
    return old_used, new_used


def _hunk_complete(header: HunkHeader, body: list[str]) -> bool:
    _old_start, old_count, _new_start, new_count, _section = header
    old_used, new_used = _body_usage(body)
    return old_used >= old_count and new_used >= new_count


def _continues_hunk(header: HunkHeader, body: list[str], line: str) -> bool:
    """Whether ``line`` is part of the current hunk body."""
    if line.startswith("\\"):
        return True  # "\ No newline at end of file" belongs to the last line
    if _hunk_complete(header, body):
        return False
    text = line.rstrip("\r\n")
    if text.startswith((" ", "+", "-")) or text == "":
        return True
    return False


def _parse_hunk_lines(header: HunkHeader, body: list[str]) -> Hunk:
    old_start, old_count, new_start, new_count, section = header
    old_line = old_start
    new_line = new_start
    lines: list[DiffLine] = []

    for raw in body:
        line = raw.rstrip("\r\n")
        if line.startswith("\\"):
            lines.append(DiffLine("no_newline", None, None, line[1:]))
            continue
        if line.startswith(" "):
            lines.append(DiffLine("context", old_line, new_line, line[1:]))
            old_line += 1
            new_line += 1
        elif line.startswith("+"):
            lines.append(DiffLine("added", None, new_line, line[1:]))
            new_line += 1
        elif line.startswith("-"):
            lines.append(DiffLine("removed", old_line, None, line[1:]))
            old_line += 1
        elif line == "":
            # A stripped trailing space on an otherwise empty context line.
            lines.append(DiffLine("context", old_line, new_line, ""))
            old_line += 1
            new_line += 1
        else:
            break
    return Hunk(old_start, old_count, new_start, new_count, section, tuple(lines))


def _finish_file(current: dict | None, files: list[FileDiff]) -> None:
    if current is None:
        return
    old_path = current["old_path"]
    new_path = current["new_path"]
    status = current["status"]
    if new_path is None and old_path is not None:
        status = "removed"
    elif old_path is None and new_path is not None:
        status = "added"
    if old_path is not None and new_path is not None and old_path != new_path:
        status = "renamed"
    hunks = tuple(_parse_hunk_lines(header, body) for header, body in current["hunks"])
    files.append(
        FileDiff(
            old_path=old_path,
            new_path=new_path,
            status=status,
            hunks=hunks,
            is_binary=bool(current["is_binary"]),
        )
    )


def _new_block(*, from_git: bool = False) -> dict:
    return {
        "old_path": None,
        "new_path": None,
        "status": "modified",
        "hunks": [],
        "is_binary": False,
        "from_git": from_git,
    }


def parse_diff(text: str) -> tuple[FileDiff, ...]:
    """Parse a unified git diff that may contain several files.

    Headers outside a hunk are recognized: ``diff --git``, ``---``/``+++``,
    ``rename from``/``rename to``, ``similarity index``, mode lines and
    ``Binary files ... differ``. Hunk bodies are consumed by their declared
    old/new line counts, so a content line that looks like a header cannot
    end a hunk early.
    """
    if not isinstance(text, str):
        raise TypeError("diff text must be a string")
    raw_lines = text.splitlines(keepends=True)
    files: list[FileDiff] = []
    current: dict | None = None
    active_header: HunkHeader | None = None
    body: list[str] = []

    def ensure_current() -> dict:
        nonlocal current
        if current is None:
            current = _new_block()
        return current

    def flush_hunk() -> None:
        nonlocal active_header, body
        if active_header is not None:
            ensure_current()["hunks"].append((active_header, body))
        active_header = None
        body = []

    for raw in raw_lines:
        line = raw.rstrip("\r\n")
        if active_header is not None and _continues_hunk(active_header, body, line):
            body.append(raw)
            continue
        if active_header is not None:
            flush_hunk()

        if line.startswith("diff --git "):
            flush_hunk()
            _finish_file(current, files)
            current = _new_block(from_git=True)
            current["old_path"], current["new_path"] = _split_diff_git_paths(
                line[len("diff --git ") :]
            )
            continue

        header = _parse_hunk_header(line)
        if header is not None:
            flush_hunk()
            ensure_current()
            active_header = header
            body = []
            continue

        if line.startswith("--- "):
            # A plain unified diff has no diff --git line: ---/+++ starts a file.
            flush_hunk()
            if current is None:
                current = _new_block()
            elif not current["from_git"] and (
                current["hunks"] or current["old_path"] is not None or current["new_path"] is not None
            ):
                _finish_file(current, files)
                current = _new_block()
            current["old_path"] = _header_path(line, "a/")
            continue
        if line.startswith("+++ ") and current is not None:
            flush_hunk()
            current["new_path"] = _header_path(line, "b/")
            continue

        if line.startswith("rename from "):
            ensure_current()["old_path"] = _unquote_git_path(line[len("rename from ") :])
            continue
        if line.startswith("rename to "):
            ensure_current()["new_path"] = _unquote_git_path(line[len("rename to ") :])
            continue
        if line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            ensure_current()["is_binary"] = True
            continue
        if line.startswith("new file mode"):
            ensure_current()["status"] = "added"
            continue
        if line.startswith("deleted file mode"):
            ensure_current()["status"] = "removed"
            continue
        if any(line.startswith(prefix) for prefix in _METADATA_PREFIXES):
            continue
        if line.startswith("@@"):
            # Malformed hunk header: skip rather than guessing coordinates.
            continue

    flush_hunk()
    _finish_file(current, files)
    return tuple(files)


def _starts_with_file_header(patch: str) -> bool:
    """True when a patch begins with a whole-file diff header."""
    if patch.startswith("diff --git "):
        return True
    lines = patch.splitlines()
    return bool(lines) and lines[0].startswith("--- ")


def parse_file_patch(
    patch: str,
    *,
    old_path: str | None = None,
    new_path: str | None = None,
    status: str = "modified",
) -> FileDiff:
    """Parse one file's patch, such as a GitHub ``patch`` field.

    GitHub's per-file patch has no ``diff --git`` or ``---``/``+++`` headers;
    the caller supplies the path and status from the file record. If the
    patch itself carries headers, they are still honored for renames.
    """
    if not isinstance(patch, str):
        raise TypeError("patch must be a string")
    if _starts_with_file_header(patch):
        parsed = parse_diff(patch)
        if len(parsed) == 1:
            item = parsed[0]
            if item.old_path is None and old_path is not None:
                item = FileDiff(
                    old_path=old_path,
                    new_path=item.new_path,
                    status=item.status,
                    hunks=item.hunks,
                    is_binary=item.is_binary,
                )
            if item.new_path is None and new_path is not None:
                item = FileDiff(
                    old_path=item.old_path,
                    new_path=new_path,
                    status=item.status,
                    hunks=item.hunks,
                    is_binary=item.is_binary,
                )
            return item

    lines = patch.splitlines(keepends=True)
    hunks: list[tuple[HunkHeader, list[str]]] = []
    active_header: HunkHeader | None = None
    body: list[str] = []
    for raw in lines:
        line = raw.rstrip("\r\n")
        header = _parse_hunk_header(line)
        if header is not None:
            if active_header is not None:
                hunks.append((active_header, body))
            active_header = header
            body = []
            continue
        if active_header is not None and _continues_hunk(active_header, body, line):
            body.append(raw)
    if active_header is not None:
        hunks.append((active_header, body))
    return FileDiff(
        old_path=old_path if old_path is not None else new_path,
        new_path=new_path if new_path is not None else old_path,
        status=status,
        hunks=tuple(_parse_hunk_lines(header, body) for header, body in hunks),
        is_binary=False,
    )
