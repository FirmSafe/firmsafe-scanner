"""Viewer renderer: hash-locked CSP, safe JSON embedding and HTML shell."""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from firmsafe.viewer import (
    ViewerRenderError,
    build_standalone_html,
    bundle_from_raw_receipts,
    compute_csp_sha256_b64,
    escape_json_for_html_script,
    render_dashboard,
    serialize_safe_html_json,
    write_dashboard_html,
    write_html_output,
)
from firmsafe.viewer import renderer as renderer_module
from firmsafe.viewer.demo_presets import build_demo_receipts, demo_receipt_files

VIEWER_DIR = Path(__file__).resolve().parents[1] / "src" / "firmsafe" / "viewer"


class HtmlCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.head_children: list[str] = []
        self.metas: list[dict[str, str]] = []
        self.scripts: list[tuple[dict[str, str], str]] = []
        self.title_parts: list[str] = []
        self._in_head = False
        self._in_title = False
        self._script_attrs: dict[str, str] | None = None
        self._script_parts: list[str] = []

    @property
    def title(self) -> str:
        return "".join(self.title_parts)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name.lower(): (value or "") for name, value in attrs}
        if tag == "head":
            self._in_head = True
            return
        if self._in_head:
            self.head_children.append(tag)
        if tag == "meta":
            self.metas.append(attributes)
        elif tag == "title":
            self._in_title = True
        elif tag == "script":
            self._script_attrs = attributes
            self._script_parts = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "head":
            self._in_head = False
        elif tag == "title":
            self._in_title = False
        elif tag == "script" and self._script_attrs is not None:
            self.scripts.append((self._script_attrs, "".join(self._script_parts)))
            self._script_attrs = None
            self._script_parts = []

    def handle_data(self, data: str) -> None:
        if self._script_attrs is not None:
            self._script_parts.append(data)
        elif self._in_title:
            self.title_parts.append(data)


def parse_html(text: str) -> HtmlCollector:
    collector = HtmlCollector()
    collector.feed(text)
    collector.close()
    return collector


def one_receipt_bundle() -> dict:
    return bundle_from_raw_receipts(
        demo_receipt_files("fintech")[:1],
        rendered_at_utc="2026-12-19T15:00:00Z",
        is_demo=True,
        demo_preset="fintech",
    )


def bundle_with_package_name(package_name: str) -> dict:
    receipt = copy.deepcopy(build_demo_receipts("fintech")[0])
    receipt["lanes"]["yours_ip_hygiene"]["findings"][0]["package_name"] = package_name
    raw = (json.dumps(receipt, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    return bundle_from_raw_receipts(
        [("evil.json", raw)],
        rendered_at_utc="2026-12-19T15:00:00Z",
    )


def test_csp_policy_is_first_head_child_and_script_digest_matches():
    html_text = build_standalone_html(one_receipt_bundle())
    parsed = parse_html(html_text)

    assert parsed.head_children[0] == "meta"
    csp_meta = parsed.metas[0]
    assert csp_meta["http-equiv"].lower() == "content-security-policy"

    executable = [
        (attrs, text)
        for attrs, text in parsed.scripts
        if attrs.get("type") != "application/json"
    ]
    assert len(executable) == 1
    app_attrs, app_script_text = executable[0]
    assert app_attrs.get("id") == "firmsafe-app"

    source_script = (VIEWER_DIR / "assets" / "viewer.js").read_text(encoding="utf-8")
    expected_script = renderer_module.strip_asset_lines(source_script)
    assert app_script_text == expected_script
    expected_digest = base64.b64encode(
        hashlib.sha256(expected_script.encode("utf-8")).digest()
    ).decode("ascii")
    assert compute_csp_sha256_b64(expected_script) == expected_digest

    expected_policy = (
        "default-src 'none'; "
        f"script-src 'sha256-{expected_digest}'; "
        "style-src 'unsafe-inline'; "
        "img-src data:; "
        "font-src 'none'; "
        "connect-src 'none'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'none'"
    )
    assert csp_meta["content"] == expected_policy
    assert html_text.index("Content-Security-Policy") < html_text.index("<style>")
    assert html_text.index("Content-Security-Policy") < html_text.index("<script")


def test_bundle_json_script_roundtrips_and_cannot_close_the_block():
    evil_package = "</script><script>alert(1)</script>"
    bundle = bundle_with_package_name(evil_package)
    html_text = build_standalone_html(bundle)
    parsed = parse_html(html_text)

    data_scripts = [
        (attrs, text)
        for attrs, text in parsed.scripts
        if attrs.get("id") == "firmsafe-bundle"
    ]
    assert len(data_scripts) == 1
    attrs, raw_json = data_scripts[0]
    assert attrs.get("type") == "application/json"
    assert "</script><script>alert(1)</script>" not in html_text
    assert (
        "\\u003c/script\\u003e\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"
        in raw_json
    )
    assert len(parsed.scripts) == 2
    decoded = json.loads(raw_json)
    assert decoded == bundle
    assert (
        decoded["receipts"][0]["normalized"]["lanes"]["yours_ip_hygiene"]["findings"][0][
            "package_name"
        ]
        == evil_package
    )


def test_json_escaping_covers_angle_brackets_ampersand_and_line_separators():
    payload = {
        "less": "</script>",
        "greater": ">",
        "amp": "a&b",
        "line_sep": "left\u2028right",
        "para_sep": "left\u2029right",
    }
    serialized = escape_json_for_html_script(payload)
    assert serialize_safe_html_json is escape_json_for_html_script
    assert "<" not in serialized
    assert ">" not in serialized
    assert "&" not in serialized
    assert "\u2028" not in serialized
    assert "\u2029" not in serialized
    assert "\\u003c/script\\u003e" in serialized
    assert "\\u003e" in serialized
    assert "\\u0026" in serialized
    assert "\\u2028" in serialized
    assert "\\u2029" in serialized
    assert json.loads(serialized) == payload


def test_report_title_is_truncated_and_escaped_as_text():
    title = '<script>alert("x")</script> & \'quote\'' + "A" * 200
    bundle = one_receipt_bundle()
    bundle["report_title"] = title
    html_text = build_standalone_html(bundle)
    parsed = parse_html(html_text)

    assert parsed.title == title[:120]
    assert "<script>alert" not in html_text
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#x27;quote&#x27;" in html_text
    executable = [
        attrs
        for attrs, _ in parsed.scripts
        if attrs.get("type") != "application/json"
    ]
    assert len(executable) == 1


def test_empty_receipts_bundle_renders_as_an_empty_shell():
    bundle = one_receipt_bundle()
    bundle["receipts"] = []
    bundle["is_demo"] = False
    bundle["demo_preset"] = None
    html_text = build_standalone_html(bundle)
    parsed = parse_html(html_text)

    data_scripts = [
        (attrs, text)
        for attrs, text in parsed.scripts
        if attrs.get("id") == "firmsafe-bundle"
    ]
    assert len(data_scripts) == 1
    assert json.loads(data_scripts[0][1]) == bundle
    assert parsed.head_children[0] == "meta"


@pytest.mark.parametrize(
    "bad_bundle",
    [
        None,
        [],
        "not a bundle",
        {},
        {"receipts": []},
        {"bundle_version": "0.2.0"},
    ],
)
def test_renderer_refuses_values_that_are_not_bundles(bad_bundle):
    with pytest.raises(ViewerRenderError):
        build_standalone_html(bad_bundle)


def test_renderer_refuses_malformed_bundle_shapes():
    wrong_version = one_receipt_bundle()
    wrong_version["bundle_version"] = "0.1.0"
    with pytest.raises(ViewerRenderError):
        build_standalone_html(wrong_version)

    missing_key = one_receipt_bundle()
    del missing_key["crosswalk_catalog"]
    with pytest.raises(ViewerRenderError):
        build_standalone_html(missing_key)

    bad_receipts = one_receipt_bundle()
    bad_receipts["receipts"] = "not a list"
    with pytest.raises(ViewerRenderError):
        build_standalone_html(bad_receipts)

    bad_receipt = one_receipt_bundle()
    del bad_receipt["receipts"][0]["normalized"]
    with pytest.raises(ViewerRenderError):
        build_standalone_html(bad_receipt)


def nested_json_value(depth: int) -> dict:
    value: object = "leaf"
    for _ in range(depth):
        value = {"nested": value}
    return value


@pytest.mark.parametrize(
    "mutate",
    [
        lambda bundle: bundle["crosswalk_catalog"].__setitem__("extra", b"bytes"),
        lambda bundle: bundle["crosswalk_catalog"].__setitem__(1, "mixed key"),
        lambda bundle: bundle["crosswalk_catalog"].__setitem__("tuple", ("a", "b")),
        lambda bundle: bundle["benchmark_reference"].__setitem__(
            "weighted_zero_comment_rate", float("nan")
        ),
        lambda bundle: bundle["benchmark_reference"].__setitem__(
            "weighted_zero_comment_rate", float("inf")
        ),
        lambda bundle: bundle["crosswalk_catalog"].__setitem__(
            "deep", nested_json_value(renderer_module.MAX_BUNDLE_DEPTH + 5)
        ),
    ],
    ids=["bytes", "mixed-key", "tuple", "nan", "infinity", "too-deep"],
)
def test_renderer_refuses_malformed_nested_values(mutate):
    bundle = one_receipt_bundle()
    mutate(bundle)
    with pytest.raises(ViewerRenderError):
        build_standalone_html(bundle)


@pytest.mark.parametrize(
    "payload",
    [
        {"bad": b"bytes"},
        {1: "mixed", "a": 2},
        {"bad": float("nan")},
        {"bad": float("inf")},
        nested_json_value(2000),
    ],
    ids=["bytes", "mixed-key", "nan", "infinity", "too-deep"],
)
def test_safe_json_serializer_turns_serialization_failures_into_render_errors(payload):
    with pytest.raises(ViewerRenderError) as caught:
        escape_json_for_html_script(payload)
    assert str(caught.value) == "viewer bundle could not be serialized"


@pytest.mark.parametrize(
    "digest",
    [
        "",
        "abc",
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        "0x" + "a" * 62,
        None,
        123,
    ],
    ids=["empty", "short", "63", "65", "uppercase", "non-hex", "prefix", "none", "int"],
)
def test_receipt_sha256_must_be_64_lowercase_hex_characters(digest):
    bundle = one_receipt_bundle()
    bundle["receipts"][0]["sha256"] = digest
    with pytest.raises(ViewerRenderError):
        build_standalone_html(bundle)


def test_output_contains_no_external_url():
    bundle = one_receipt_bundle()
    html_text = build_standalone_html(bundle)
    lowered = html_text.lower()
    # The only address-shaped text is the SVG namespace identifier of the script.
    namespace = '"http://www.w3.org/2000/svg"'
    assert lowered.count(namespace) == 1
    assert "http://" not in lowered.replace(namespace, "")
    assert "https://" not in lowered
    assert not re.search(r"url\s*\(", lowered)
    assert not re.search(r"(?:src|href)\s*=\s*[\"']?(?:https?:)?//", lowered)


def test_renderer_reads_only_the_three_assets(monkeypatch):
    reads: list[str] = []

    class RecordingPath:
        def __init__(self, path: Path) -> None:
            self._path = path

        def joinpath(self, child: str) -> "RecordingPath":
            return RecordingPath(self._path / child)

        def read_text(self, encoding: str = "utf-8") -> str:
            reads.append(self._path.relative_to(VIEWER_DIR).as_posix())
            return self._path.read_text(encoding=encoding)

    monkeypatch.setattr(
        renderer_module.resources,
        "files",
        lambda package: RecordingPath(VIEWER_DIR),
    )

    build_standalone_html(one_receipt_bundle())
    assert reads == [
        "assets/template.html",
        "assets/viewer.css",
        "assets/viewer.js",
    ]


def test_render_dashboard_writes_to_path_or_stdout(tmp_path):
    bundle = one_receipt_bundle()
    expected = render_dashboard(bundle)

    target = tmp_path / "dashboard.html"
    assert render_dashboard(bundle, output=target) == expected
    assert target.read_text(encoding="utf-8") == expected

    second = tmp_path / "second.html"
    assert write_dashboard_html(bundle, second) == expected
    assert second.read_text(encoding="utf-8") == expected

    buffer = io.StringIO()
    assert render_dashboard(bundle, "-", stream=buffer) == expected
    assert buffer.getvalue() == expected

    second_buffer = io.StringIO()
    write_html_output(expected, "-", stream=second_buffer)
    assert second_buffer.getvalue() == expected


def test_write_refuses_symbolic_link_at_output_path(tmp_path):
    real = tmp_path / "real.html"
    real.write_text("original", encoding="utf-8")
    link = tmp_path / "output.html"
    link.symlink_to(real)

    with pytest.raises(ViewerRenderError) as caught:
        render_dashboard(one_receipt_bundle(), output=link)
    assert "symbolic link" in str(caught.value)
    assert link.is_symlink()
    assert real.read_text(encoding="utf-8") == "original"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["output.html", "real.html"]

    dangling = tmp_path / "dangling.html"
    dangling.symlink_to(tmp_path / "missing.html")
    with pytest.raises(ViewerRenderError):
        write_html_output("html", dangling)
    assert dangling.is_symlink()
    assert not (tmp_path / "missing.html").exists()


def test_replace_failure_raises_fixed_error_and_leaves_no_partial_file(tmp_path, monkeypatch):
    target = tmp_path / "output.html"
    target.write_text("existing", encoding="utf-8")

    def failing_replace(source, destination):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(renderer_module.os, "replace", failing_replace)
    with pytest.raises(ViewerRenderError) as caught:
        render_dashboard(one_receipt_bundle(), output=target)
    assert str(caught.value) == "viewer HTML could not be written"
    assert "No space" not in str(caught.value)
    assert target.read_text(encoding="utf-8") == "existing"
    assert [path.name for path in tmp_path.iterdir()] == ["output.html"]


def test_temp_file_creation_failure_raises_fixed_error(tmp_path, monkeypatch):
    def failing_mkstemp(**kwargs):
        raise OSError(13, "Permission denied")

    monkeypatch.setattr(renderer_module.tempfile, "mkstemp", failing_mkstemp)
    target = tmp_path / "output.html"
    with pytest.raises(ViewerRenderError) as caught:
        render_dashboard(one_receipt_bundle(), output=target)
    assert str(caught.value) == "viewer HTML could not be written"
    assert "Permission denied" not in str(caught.value)
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []


def test_stream_write_failure_raises_fixed_error():
    class BrokenStream:
        def write(self, text):
            raise OSError(32, "Broken pipe")

        def flush(self):
            raise AssertionError("flush should not run after a failed write")

    with pytest.raises(ViewerRenderError) as caught:
        render_dashboard(one_receipt_bundle(), "-", stream=BrokenStream())
    assert str(caught.value) == "viewer HTML could not be written"
    assert "Broken pipe" not in str(caught.value)

def test_line_stripping_removes_indentation_blank_lines_and_whole_line_comments():
    script = "\n".join(
        [
            "// whole line comment",
            "function example() {",
            "  return 1;",
            "",
            "  // another comment",
            "}",
            "",
        ]
    )
    assert renderer_module.strip_asset_lines(script) == "function example() {\nreturn 1;\n}\n"

    sheet = "\n".join(
        [
            "/* header comment */",
            "body {",
            "  color: red;",
            "",
            "}",
            "",
        ]
    )
    assert renderer_module.strip_asset_lines(sheet) == "body {\ncolor: red;\n}\n"


def test_style_sheet_universal_selector_and_block_comments_survive():
    sheet = "\n".join(
        [
            "/* Header comment",
            " * second comment line",
            " */",
            "* { box-sizing: border-box; }",
            "body { color: red; }",
            "",
        ]
    )
    stripped = renderer_module.strip_asset_lines(sheet)
    assert "* { box-sizing: border-box; }" in stripped
    assert "body { color: red; }" in stripped
    assert "Header comment" not in stripped
    assert "second comment line" not in stripped

    html_text = build_standalone_html(one_receipt_bundle())
    assert "* { box-sizing: border-box; }" in html_text


def _assert_no_multiline_literals(source: str, *, is_js: bool) -> None:
    assert "`" not in source
    if is_js:
        index = 0
        length = len(source)
        last = ""
        regex_after = {
            "", "(", "[", "{", ",", ";", "=", ":", "!", "?", "&", "|", "+", "-",
            "*", "%", "^", "~", "<", ">", "return", "throw", "case", "delete",
            "void", "typeof", "instanceof", "in", "of", "new", "yield", "await",
            "else", "do",
        }
        while index < length:
            char = source[index]
            if char in " \t\r\n":
                index += 1
                continue
            following = source[index + 1] if index + 1 < length else ""
            if char == "/" and following == "/":
                newline = source.find("\n", index)
                index = length if newline < 0 else newline + 1
                continue
            if char == "/" and following == "*":
                end = source.find("*/", index + 2)
                index = length if end < 0 else end + 2
                continue
            if char in "\"'":
                quote = char
                cursor = index + 1
                while cursor < length:
                    if source[cursor] == "\\":
                        cursor += 2
                        continue
                    assert source[cursor] not in "\n\r"
                    if source[cursor] == quote:
                        cursor += 1
                        break
                    cursor += 1
                index = cursor
                last = "string"
                continue
            if char == "/" and last in regex_after:
                cursor = index + 1
                in_class = False
                while cursor < length:
                    if source[cursor] == "\\":
                        cursor += 2
                        continue
                    if source[cursor] == "[":
                        in_class = True
                    elif source[cursor] == "]":
                        in_class = False
                    elif source[cursor] == "/" and not in_class:
                        cursor += 1
                        while cursor < length and source[cursor].isalpha():
                            cursor += 1
                        break
                    cursor += 1
                index = cursor
                last = "regex"
                continue
            if char.isalpha() or char in "_$":
                cursor = index + 1
                while cursor < length and (
                    source[cursor].isalnum() or source[cursor] in "_$"
                ):
                    cursor += 1
                last = source[index:cursor]
                index = cursor
                continue
            index += 1
            last = char
        return
    index = 0
    while index < len(source):
        char = source[index]
        if char in "\"'":
            quote = char
            cursor = index + 1
            while cursor < len(source):
                if source[cursor] == "\\":
                    cursor += 2
                    continue
                assert source[cursor] not in "\n\r"
                if source[cursor] == quote:
                    cursor += 1
                    break
                cursor += 1
            index = cursor
            continue
        index += 1


def test_viewer_assets_have_no_multiline_string_or_template_literal():
    script = (VIEWER_DIR / "assets" / "viewer.js").read_text(encoding="utf-8")
    sheet = (VIEWER_DIR / "assets" / "viewer.css").read_text(encoding="utf-8")
    _assert_no_multiline_literals(script, is_js=True)
    _assert_no_multiline_literals(sheet, is_js=False)


def test_sources_are_embedded_as_stripped_lines_only():
    bundle = one_receipt_bundle()
    html_text = build_standalone_html(bundle)
    source_script = (VIEWER_DIR / "assets" / "viewer.js").read_text(encoding="utf-8")
    parsed = parse_html(html_text)
    executable = [text for attrs, text in parsed.scripts if attrs.get("id") == "firmsafe-app"]
    assert executable == [renderer_module.strip_asset_lines(source_script)]
    assert executable[0] != source_script

