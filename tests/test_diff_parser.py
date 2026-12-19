"""Offline tests for the deterministic unified-diff parser on recorded fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from firmsafe.vcs.diff_parser import parse_diff, parse_file_patch

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_multi_hunk_coordinates_are_exact_across_three_hunks():
    files = parse_diff(load("multi_hunk.diff"))
    assert len(files) == 1
    diff = files[0]
    assert diff.old_path == diff.new_path == "services/billing/charge.py"
    assert diff.status == "modified"
    assert len(diff.hunks) == 3
    assert [
        (line.kind, line.old_line, line.new_line, line.content)
        for line in diff.hunks[0].lines
    ] == [
        ("context", 1, 1, '"""Billing charge service."""'),
        ("context", 2, 2, "import logging"),
        ("removed", 3, None, "old_limit = 100"),
        ("added", None, 3, "new_limit = 500"),
        ("added", None, 4, "another = True"),
        ("context", 4, 5, ""),
        ("context", 5, 6, "def charge(amount):"),
    ]
    assert [
        (line.kind, line.old_line, line.new_line)
        for line in diff.hunks[1].lines
    ] == [
        ("context", 40, 41),
        ("removed", 41, None),
        ("added", None, 42),
        ("context", 42, 43),
        ("context", 43, 44),
    ]
    assert [
        (line.kind, line.new_line, line.content)
        for line in diff.hunks[2].lines
    ] == [
        ("context", 92, "    def total(self):"),
        ("removed", None, "        return self._total"),
        ("added", 93, "        # retention_days must not drift"),
        ("added", 94, "        return self._total"),
    ]
    assert sorted(diff.coordinate_map) == [
        1, 2, 3, 4, 5, 6, 41, 42, 43, 44, 92, 93, 94
    ]
    assert [line.new_line for line in diff.added_lines] == [3, 4, 42, 93, 94]
    annotated = diff.annotated_lines()
    assert "[L42] +    if amount <= 0 or amount > new_limit:" in annotated
    assert "[OLD L41] -    if amount <= 0:" in annotated
    assert "[L94] +        return self._total" in annotated


def test_rename_with_multiple_hunks_keeps_both_paths_and_new_coordinates():
    files = parse_diff(load("rename_multi_hunk.diff"))
    assert len(files) == 1
    diff = files[0]
    assert diff.old_path == "services/billing/old_charge.py"
    assert diff.new_path == "services/payments/new_charge.py"
    assert diff.path == "services/payments/new_charge.py"
    assert diff.status == "renamed"
    assert len(diff.hunks) == 2
    assert sorted(diff.coordinate_map) == [1, 2, 3, 8, 9, 10, 11]
    hunk2 = diff.hunks[1]
    assert [(line.kind, line.old_line, line.new_line) for line in hunk2.lines] == [
        ("context", 8, 8),
        ("added", None, 9),
        ("added", None, 10),
        ("context", 9, 11),
    ]
    assert diff.coordinate_map[11].content == "old eleven"
    assert diff.added_lines[0].new_line == 2
    assert [line.new_line for line in diff.added_lines] == [2, 9, 10]


def test_pure_rename_without_hunks_is_recognized():
    files = parse_diff(
        "diff --git a/old.txt b/new.txt\n"
        "similarity index 100%\n"
        "rename from old.txt\n"
        "rename to new.txt\n"
    )
    assert len(files) == 1
    assert files[0].old_path == "old.txt"
    assert files[0].new_path == "new.txt"
    assert files[0].status == "renamed"
    assert files[0].hunks == ()


def test_new_and_deleted_files_handle_dev_null_headers():
    files = parse_diff(load("new_and_deleted.diff"))
    assert len(files) == 2
    added, removed = files
    assert added.old_path is None and added.new_path == "services/billing/new.py"
    assert added.status == "added"
    assert sorted(added.coordinate_map) == [1, 2, 3]
    assert all(line.kind == "added" for line in added.hunks[0].lines)
    assert removed.old_path == "services/billing/old.py" and removed.new_path is None
    assert removed.status == "removed"
    assert removed.coordinate_map == {}
    assert [line.old_line for line in removed.hunks[0].lines] == [1, 2]


def test_no_newline_marker_does_not_shift_coordinates():
    files = parse_diff(load("no_newline.diff"))
    assert len(files) == 1
    lines = files[0].hunks[0].lines
    assert [line.kind for line in lines] == [
        "context", "removed", "no_newline", "added", "no_newline"
    ]
    assert sorted(files[0].coordinate_map) == [1, 2]
    assert files[0].coordinate_map[2].content == "last new"


def test_plain_unified_diff_with_multiple_files():
    files = parse_diff(
        "--- a/a.py\n"
        "+++ b/a.py\n"
        "@@ -1 +1 @@\n"
        "-old\n"
        "+new\n"
        "--- a/b.py\n"
        "+++ b/b.py\n"
        "@@ -5,2 +5,2 @@\n"
        " keep\n"
        "-gone\n"
        "+added\n"
    )
    assert [f.new_path for f in files] == ["a.py", "b.py"]
    assert sorted(files[0].coordinate_map) == [1]
    assert sorted(files[1].coordinate_map) == [5, 6]
    assert files[1].coordinate_map[6].content == "added"


def test_hunk_content_that_looks_like_a_header_stays_in_the_hunk():
    files = parse_diff(
        "diff --git a/x.sql b/x.sql\n"
        "--- a/x.sql\n"
        "+++ b/x.sql\n"
        "@@ -1,2 +1,3 @@\n"
        " context\n"
        "+diff --git a/fake b/fake\n"
        "-old\n"
        "+new\n"
    )
    diff = files[0]
    assert len(diff.hunks) == 1
    assert [line.kind for line in diff.hunks[0].lines] == [
        "context", "added", "removed", "added"
    ]
    assert diff.coordinate_map[2].content == "diff --git a/fake b/fake"
    assert diff.coordinate_map[3].content == "new"


def test_parse_file_patch_without_headers_uses_supplied_path_and_coordinates():
    patch = "@@ -142,2 +142,2 @@\n context\n-old_value\n+new_value\n"
    diff = parse_file_patch(
        patch,
        old_path="services/billing/charge.py",
        new_path="services/billing/charge.py",
        status="modified",
    )
    assert diff.path == "services/billing/charge.py"
    assert diff.status == "modified"
    assert sorted(diff.coordinate_map) == [142, 143]
    assert diff.coordinate_map[142].content == "context"
    assert diff.coordinate_map[143].content == "new_value"
    assert diff.added_lines[0].new_line == 143


def test_parse_file_patch_honors_rename_headers_when_present():
    patch = (
        "diff --git a/old.py b/new.py\n"
        "similarity index 90%\n"
        "rename from old.py\n"
        "rename to new.py\n"
        "--- a/old.py\n"
        "+++ b/new.py\n"
        "@@ -1 +1 @@\n"
        "-before\n"
        "+after\n"
    )
    diff = parse_file_patch(patch, old_path="old.py", new_path="new.py", status="renamed")
    assert diff.old_path == "old.py" and diff.new_path == "new.py"
    assert diff.status == "renamed"
    assert diff.coordinate_map[1].content == "after"


def test_binary_file_and_quoted_paths_are_parsed_safely():
    files = parse_diff(
        'diff --git "a/dir/with space.bin" "b/dir/with space.bin"\n'
        "Binary files a/dir/with space.bin and b/dir/with space.bin differ\n"
    )
    assert len(files) == 1
    assert files[0].new_path == "dir/with space.bin"
    assert files[0].is_binary is True
    assert files[0].hunks == ()


def test_hunk_header_with_unbounded_digits_is_rejected_cleanly():
    huge = "9" * 5000
    files = parse_diff(
        "diff --git a/x.py b/x.py\n"
        "--- a/x.py\n"
        "+++ b/x.py\n"
        f"@@ -{huge} +1 @@\n"
        "+new\n"
    )
    assert len(files) == 1
    assert files[0].hunks == ()
    diff = parse_file_patch(
        f"@@ -1 +1,{huge} @@\n+new\n", old_path="x.py", new_path="x.py"
    )
    assert diff.hunks == ()


def test_parser_rejects_non_text():
    with pytest.raises(TypeError):
        parse_diff(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        parse_file_patch(None)  # type: ignore[arg-type]
