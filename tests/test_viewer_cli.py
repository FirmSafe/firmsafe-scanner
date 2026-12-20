"""CLI tests for the zero-egress browser viewer (`firmsafe render`)."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path

import pytest

from firmsafe import cli
from firmsafe.verify_export import verify_json_bytes
from firmsafe.viewer import DEMO_PRESETS, build_demo_receipts, demo_receipt_files

_BUNDLE_RE = re.compile(
    r'<script id="firmsafe-bundle"[^>]*>(.*?)</script>', re.DOTALL
)


def _bundle_from_html(html_text: str) -> dict:
    match = _BUNDLE_RE.search(html_text)
    assert match is not None
    return json.loads(match.group(1))


def _write_receipt_file(tmp_path: Path, name: str, raw: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(raw)
    return path


def _write_all_suppressed(tmp_path: Path, name: str = "suppressed.json") -> Path:
    document = copy.deepcopy(build_demo_receipts("fintech")[0])
    document["generated_at_utc"] = "2030-01-01T00:00:00Z"
    document["lanes"]["oversight"]["critical_path_modules"] = [
        {
            "module_path": "src/tiny",
            "status": "SUPPRESSED_K_ANONYMITY",
            "basis": "COGNITIVE_MD",
        },
        {
            "module_path": "src/small",
            "status": "SUPPRESSED_LOW_SAMPLE",
            "basis": "COGNITIVE_MD",
        },
    ]
    raw = (json.dumps(document, indent=2) + "\n").encode("utf-8")
    return _write_receipt_file(tmp_path, name, raw)


def _write_poisoned(tmp_path: Path, name: str = "poisoned.json") -> Path:
    document = copy.deepcopy(build_demo_receipts("fintech")[0])
    document["lanes"]["oversight"]["critical_path_modules"][0]["module_path"] = (
        "src/leak@example.com"
    )
    raw = (json.dumps(document, indent=2) + "\n").encode("utf-8")
    return _write_receipt_file(tmp_path, name, raw)


def test_render_single_receipt_to_file(tmp_path, capsys):
    raw = demo_receipt_files("fintech")[0][1]
    receipt = _write_receipt_file(tmp_path, "firmsafe-summary.json", raw)
    output = tmp_path / "dashboard.html"

    assert cli.main(["render", str(receipt), "-o", str(output)]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    html_text = output.read_text(encoding="utf-8")
    bundle = _bundle_from_html(html_text)
    assert len(bundle["receipts"]) == 1
    assert bundle["receipts"][0]["source_filename"] == "firmsafe-summary.json"
    assert bundle["receipts"][0]["canonical_json"] == raw.decode("utf-8")
    assert bundle["is_demo"] is False
    assert bundle["show_benchmark_overlay"] is True
    assert not list(tmp_path.glob("*.tmp"))


def test_render_directory_of_several_receipts_is_non_recursive(tmp_path):
    history = tmp_path / "history"
    history.mkdir()
    for filename, raw in demo_receipt_files("ai-saas")[:3]:
        (history / filename).write_bytes(raw)
    (history / "notes.txt").write_text("ignored", encoding="utf-8")
    nested = history / "nested"
    nested.mkdir()
    (nested / "ignored.json").write_bytes(demo_receipt_files("ai-saas")[3][1])
    output = tmp_path / "timeline.html"

    code = cli.main(
        ["render", str(history), "-o", str(output), "--title", "History Report"]
    )
    assert code == 0
    bundle = _bundle_from_html(output.read_text(encoding="utf-8"))
    assert len(bundle["receipts"]) == 3
    assert [item["source_filename"] for item in bundle["receipts"]] == [
        "ai-saas-demo-week-1.json",
        "ai-saas-demo-week-2.json",
        "ai-saas-demo-week-3.json",
    ]
    assert bundle["report_title"] == "History Report"


@pytest.mark.parametrize("preset", DEMO_PRESETS)
def test_render_each_demo_preset(tmp_path, preset):
    output = tmp_path / f"{preset}.html"
    assert cli.main(["render", "--demo", preset, "-o", str(output)]) == 0
    bundle = _bundle_from_html(output.read_text(encoding="utf-8"))
    assert bundle["is_demo"] is True
    assert bundle["demo_preset"] == preset
    assert len(bundle["receipts"]) == 6
    assert all(item["is_demo"] is True for item in bundle["receipts"])
    assert all(item["demo_preset"] == preset for item in bundle["receipts"])
    assert "SYNTHETIC DEMO DATASET" in output.read_text(encoding="utf-8")


def test_render_demo_without_preset_defaults_to_fintech(tmp_path):
    output = tmp_path / "demo.html"
    assert cli.main(["render", "--demo", "-o", str(output)]) == 0
    bundle = _bundle_from_html(output.read_text(encoding="utf-8"))
    assert bundle["demo_preset"] == "fintech"
    assert len(bundle["receipts"]) == 6


def test_render_empty_shell_embeds_one_verified_demo_set(tmp_path):
    output = tmp_path / "index.html"
    assert cli.main(["render", "--empty-shell", "-o", str(output)]) == 0
    bundle = _bundle_from_html(output.read_text(encoding="utf-8"))
    assert bundle["receipts"] == []
    assert bundle["is_demo"] is False
    assert bundle["demo_preset"] is None
    assert bundle["demo_bundle"]["demo_preset"] == "fintech"
    demo_receipts = bundle["demo_bundle"]["receipts"]
    assert len(demo_receipts) == 6
    for receipt in demo_receipts:
        raw = receipt["canonical_json"].encode("utf-8")
        assert verify_json_bytes(raw) == receipt["sha256"]
        assert receipt["sha256"] == hashlib.sha256(raw).hexdigest()


def test_render_to_stdout_writes_only_html(tmp_path, capsys, monkeypatch):
    raw = demo_receipt_files("fintech")[0][1]
    receipt = _write_receipt_file(tmp_path, "firmsafe-summary.json", raw)
    opened: list[str] = []
    monkeypatch.setattr(cli.webbrowser, "open", lambda uri: opened.append(uri) or True)
    monkeypatch.delenv("CI", raising=False)

    assert cli.main(["render", str(receipt), "-o", "-", "--open"]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("<!DOCTYPE html>")
    assert captured.err == ""
    assert _bundle_from_html(captured.out)["receipts"][0]["source_filename"] == (
        "firmsafe-summary.json"
    )
    assert opened == []


def test_render_open_uses_local_file_uri_and_skips_ci(tmp_path, monkeypatch):
    raw = demo_receipt_files("fintech")[0][1]
    receipt = _write_receipt_file(tmp_path, "firmsafe-summary.json", raw)
    output = tmp_path / "dashboard.html"
    opened: list[str] = []
    monkeypatch.setattr(cli.webbrowser, "open", lambda uri: opened.append(uri) or True)
    monkeypatch.delenv("CI", raising=False)

    assert cli.main(["render", str(receipt), "-o", str(output), "--open"]) == 0
    assert opened == [output.resolve().as_uri()]
    assert opened[0].startswith("file:///")

    second = tmp_path / "second.html"
    monkeypatch.setenv("CI", "true")
    assert cli.main(["render", str(receipt), "-o", str(second), "--open"]) == 0
    assert opened == [output.resolve().as_uri()]


def test_render_title_is_plain_text_and_truncated(tmp_path):
    raw = demo_receipt_files("fintech")[0][1]
    receipt = _write_receipt_file(tmp_path, "firmsafe-summary.json", raw)
    output = tmp_path / "dashboard.html"

    title = "A" * 100 + "\n\r\x00" + "B" * 100
    assert cli.main(["render", str(receipt), "-o", str(output), "--title", title]) == 0
    bundle = _bundle_from_html(output.read_text(encoding="utf-8"))
    assert len(bundle["report_title"]) == 120
    assert bundle["report_title"] == "A" * 100 + " " + "B" * 19
    assert "\n" not in bundle["report_title"] and "\r" not in bundle["report_title"]


def test_render_no_benchmark_overlay_flag(tmp_path):
    raw = demo_receipt_files("fintech")[0][1]
    receipt = _write_receipt_file(tmp_path, "firmsafe-summary.json", raw)
    output = tmp_path / "dashboard.html"
    assert (
        cli.main(
            ["render", str(receipt), "-o", str(output), "--no-benchmark-overlay"]
        )
        == 0
    )
    bundle = _bundle_from_html(output.read_text(encoding="utf-8"))
    assert bundle["show_benchmark_overlay"] is False


def test_render_all_suppressed_latest_receipt_exits_zero_with_one_notice(tmp_path, capsys):
    path = _write_all_suppressed(tmp_path)
    output = tmp_path / "suppressed.html"
    assert cli.main(["render", str(path), "-o", str(output)]) == 0
    assert output.exists()
    captured = capsys.readouterr()
    assert captured.out == ""
    notice_lines = [line for line in captured.err.splitlines() if line.strip()]
    assert len(notice_lines) == 1
    assert "suppressed" in notice_lines[0]


@pytest.mark.parametrize(
    "argv",
    [
        ["render"],
        ["render", "does-not-exist.json"],
        ["render", "--demo", "fintech", "--empty-shell"],
        ["render", "--demo", "fintech", "receipt.json"],
        ["render", "--empty-shell", "receipt.json"],
    ],
)
def test_render_usage_errors_exit_three(tmp_path, argv):
    assert cli.main(argv) == 3


def test_render_empty_directory_and_invalid_json_exit_three(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert cli.main(["render", str(empty), "-o", str(tmp_path / "a.html")]) == 3
    assert not (tmp_path / "a.html").exists()

    broken = tmp_path / "broken.json"
    broken.write_text('{"secret_marker": "TOPSECRET_VALUE",', encoding="utf-8")
    output = tmp_path / "broken.html"
    assert cli.main(["render", str(broken), "-o", str(output)]) == 3
    captured = capsys.readouterr()
    assert "TOPSECRET_VALUE" not in captured.out
    assert "TOPSECRET_VALUE" not in captured.err
    assert not output.exists()
    assert not list(tmp_path.glob("*.tmp"))


def test_render_verification_failure_exits_two_without_output_or_value_echo(tmp_path, capsys):
    poisoned = _write_poisoned(tmp_path)
    output = tmp_path / "dashboard.html"
    code = cli.main(["render", str(poisoned), "-o", str(output)])
    assert code == 2
    captured = capsys.readouterr()
    assert "[FIRMSAFE-VERIFY-FAIL] rule=RULE_FORBIDDEN_EMAIL" in captured.err
    assert "path=$.lanes.oversight.critical_path_modules[0].module_path" in captured.err
    assert "leak@example.com" not in captured.out
    assert "leak@example.com" not in captured.err
    assert not output.exists()
    assert not list(tmp_path.glob("*.tmp"))

    existing = tmp_path / "existing.html"
    existing.write_text("keep me", encoding="utf-8")
    assert cli.main(["render", str(poisoned), "-o", str(existing)]) == 2
    assert existing.read_text(encoding="utf-8") == "keep me"
    assert not list(tmp_path.glob("*.tmp"))


def test_render_write_failure_exits_three(tmp_path):
    raw = demo_receipt_files("fintech")[0][1]
    receipt = _write_receipt_file(tmp_path, "firmsafe-summary.json", raw)
    output = tmp_path / "missing-dir" / "dashboard.html"
    assert cli.main(["render", str(receipt), "-o", str(output)]) == 3
    assert not output.exists()


def test_render_invalid_demo_preset_exits_three():
    with pytest.raises(SystemExit) as exited:
        cli.main(["render", "--demo", "unknown"])
    assert exited.value.code == 3
