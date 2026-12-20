"""Browser runtime: SHA-256 fallback, verifier mirror, normalization, CSV and safety."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import random
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from firmsafe import verify_export as ve
from firmsafe.viewer import ViewerLoadError, normalize_receipt
from firmsafe.viewer.demo_presets import DEMO_PRESETS, build_demo_receipts, demo_receipt_files
from firmsafe.viewer.renderer import strip_asset_lines

VIEWER_JS = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "firmsafe"
    / "viewer"
    / "assets"
    / "viewer.js"
)

NODE_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
vm.runInThisContext(fs.readFileSync(input.viewer_js, "utf8"), { filename: "viewer.js" });
const api = globalThis.FirmSafeViewer;

function bytesFromB64(value) {
  return new Uint8Array(Buffer.from(value, "base64"));
}

function errorToObject(error) {
  return {
    code: error && (error.code || error.rule) ? (error.code || error.rule) : null,
    rule: error && error.rule ? error.rule : null,
    path: error && error.path ? error.path : null,
    message: String(error && error.message ? error.message : error)
  };
}

(async function () {
  let result = null;
  if (input.mode === "sha") {
    const fallback = input.vectors.map(function (entry) {
      return api.cryptoSha256.sha256Fallback(bytesFromB64(entry.b64));
    });
    const subtle = [];
    if (globalThis.crypto && globalThis.crypto.subtle) {
      for (const entry of input.vectors) {
        subtle.push(await api.cryptoSha256.sha256Hex(bytesFromB64(entry.b64)));
      }
    }
    result = { fallback: fallback, subtle: subtle };
  } else if (input.mode === "verify") {
    result = [];
    for (const entry of input.receipts) {
      try {
        const verified = await api.verifyReceiptInBrowser(bytesFromB64(entry.b64));
        const normalized = api.normalizeReceipt(verified.document);
        result.push({
          ok: true,
          sha256: verified.sha256,
          normalized: input.includeNormalized ? normalized : null
        });
      } catch (error) {
        result.push({ ok: false, error: errorToObject(error) });
      }
    }
  } else if (input.mode === "normalize") {
    const doc = JSON.parse(bytesFromB64(input.b64).length ? Buffer.from(input.b64, "base64").toString("utf8") : "null");
    try {
      result = { ok: true, normalized: api.normalizeReceipt(doc) };
    } catch (error) {
      result = { ok: false, error: errorToObject(error) };
    }
  } else if (input.mode === "csv") {
    result = {
      escaped: input.cells.map(api.exporters.escapeCsvCell),
      csv: api.exporters.csvFromRows(input.rows)
    };
  } else if (input.mode === "csv_raw") {
    const receipts = [];
    for (const entry of input.receipts) {
      const bytes = bytesFromB64(entry.b64);
      const verified = await api.verifyReceiptInBrowser(bytes);
      receipts.push({
        sha256: verified.sha256,
        normalized: api.normalizeReceipt(verified.document)
      });
    }
    result = {
      rows: api.buildCsvRows(receipts),
      csv: api.buildCsv(receipts)
    };
  } else if (input.mode === "print") {
    let called = false;
    api.triggerPrint({ print: function () { called = true; } });
    result = called;
  } else if (input.mode === "file_size") {
    const store = api.createStateStore({}, []);
    let arrayBufferCalled = false;
    const oversizedFile = {
      name: "oversized.json",
      size: api.MAX_RECEIPT_BYTES + 1,
      arrayBuffer: async function () {
        arrayBufferCalled = true;
        throw new Error("oversized receipt must not be read");
      }
    };
    await api.dropzoneController.processFilesForStore(store, [oversizedFile]);
    const state = store.getState();
    result = {
      arrayBufferCalled: arrayBufferCalled,
      receipts: state.receipts.length,
      errors: state.errors,
      nestingLimit: api.MAX_JSON_NESTING_DEPTH
    };
  } else {
    throw new Error("unknown mode");
  }
  process.stdout.write(JSON.stringify({ ok: true, result: result }));
})().catch(function (error) {
  process.stdout.write(JSON.stringify({ ok: false, error: errorToObject(error) }));
});
"""


def run_node(payload: dict, viewer_js: Path = VIEWER_JS) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node executable is not installed; skipping browser runtime tests")
    request = {"viewer_js": str(viewer_js), **payload}
    completed = subprocess.run(
        [node, "-e", NODE_HARNESS],
        input=json.dumps(request),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"node exited with {completed.returncode}: {completed.stderr[-2000:]}"
        )
    response = json.loads(completed.stdout)
    if not response.get("ok"):
        raise AssertionError(f"node harness failed: {response.get('error')}")
    return response["result"]


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def v01_receipt() -> dict:
    return {
        "schema_version": "0.1.0",
        "generated_at_utc": "2026-09-19T12:00:00Z",
        "window_days": 90,
        "policy_mode": "explicit",
        "privacy_policy": {
            "min_contributors_k": 3,
            "min_large_prs_n": 3,
            "contributor_window_days": 180,
        },
        "repo_overview": {
            "total_merged_prs_analyzed": 120,
            "bots_and_excluded_prs_skipped": 20,
            "critical_path_merged_prs": 24,
            "critical_path_pr_share_pct": 20.0,
        },
        "critical_path_modules": [
            {
                "module_path": "services/billing",
                "status": "REPORTED",
                "basis": "COGNITIVE_MD",
                "large_critical_path_pr_count": 9,
                "folded_duplicate_pr_count": 4,
                "zero_comment_approval_rate": 0.444,
                "fast_uncommented_approval_rate": 0.222,
                "median_last_push_to_approval_min": 4.2,
                "post_first_review_commit_ratio": 0.111,
                "risk_flag": "HIGH_REVIEW_COMPRESSION",
            },
            {
                "module_path": "services/routes/{id}",
                "status": "SUPPRESSED_K_ANONYMITY",
                "basis": "CODEOWNERS",
            },
        ],
    }


def serialize(document: dict) -> bytes:
    return (json.dumps(document, indent=2, ensure_ascii=True) + "\n").encode("utf-8")


def test_js_sha256_fallback_matches_python_on_vectors_and_random_bytes():
    rng = random.Random(20261219)
    vectors = [
        b"",
        b"abc",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "FirmSafe — vérification ✓ 日本語".encode("utf-8"),
    ]
    for length in (1, 2, 55, 56, 57, 63, 64, 65, 119, 120, 128, 1000):
        vectors.append(rng.randbytes(length))

    result = run_node(
        {
            "mode": "sha",
            "vectors": [{"b64": b64(item)} for item in vectors],
        }
    )
    expected = [hashlib.sha256(item).hexdigest() for item in vectors]
    assert result["fallback"] == expected
    if result["subtle"]:
        assert result["subtle"] == expected


def test_verifier_mirror_accepts_all_demo_receipts_of_every_preset():
    receipts = []
    expected_hashes = []
    for preset in DEMO_PRESETS:
        for name, raw in demo_receipt_files(preset):
            receipts.append({"name": name, "b64": b64(raw)})
            expected_hashes.append(hashlib.sha256(raw).hexdigest())

    result = run_node({"mode": "verify", "receipts": receipts, "includeNormalized": False})
    assert len(result) == 18
    for item, expected in zip(result, expected_hashes):
        assert item["ok"] is True, item
        assert item["sha256"] == expected


def poison_cases():
    def add_email(document):
        document["lanes"]["safe_compliance"]["findings"][0]["signal_category"] = (
            "LOG alice@example.com"
        )

    def add_handle(document):
        document["lanes"]["safe_compliance"]["findings"][0]["signal_category"] = (
            "LOG @operator"
        )

    def add_diff_key(document):
        document["lanes"]["safe_compliance"]["findings"][0]["diff"] = "secret diff body"

    def add_suppressed_metric(document):
        document["lanes"]["oversight"]["critical_path_modules"][2]["zero_comment_approval_rate"] = 0.25

    def lower_privacy_floor(document):
        document["privacy_policy"]["min_contributors_k"] = 2

    def low_large_pr_count(document):
        document["lanes"]["oversight"]["critical_path_modules"][0]["large_critical_path_pr_count"] = 1

    return [
        (add_email, "alice@example.com", "RULE_FORBIDDEN_EMAIL",
         "$.lanes.safe_compliance.findings[0].signal_category"),
        (add_handle, "@operator", "RULE_FORBIDDEN_HANDLE",
         "$.lanes.safe_compliance.findings[0].signal_category"),
        (add_diff_key, "secret diff body", "RULE_FORBIDDEN_KEY",
         "$.lanes.safe_compliance.findings[0].<unknown_key>"),
        (add_suppressed_metric, "0.25", "RULE_SCHEMA_KEYS",
         "$.lanes.oversight.critical_path_modules[2].zero_comment_approval_rate"),
        (lower_privacy_floor, "2", "RULE_SCHEMA_VALUE",
         "$.privacy_policy.min_contributors_k"),
        (low_large_pr_count, "1", "RULE_SCHEMA_VALUE",
         "$.lanes.oversight.critical_path_modules[0].large_critical_path_pr_count"),
    ]


@pytest.mark.parametrize(
    "mutator, secret, expected_rule, expected_path",
    poison_cases(),
)
def test_verifier_mirror_refuses_poisoned_receipts_without_echoing_values(
    mutator, secret, expected_rule, expected_path
):
    base = build_demo_receipts("fintech")[0]
    document = copy.deepcopy(base)
    mutator(document)
    raw = serialize(document)

    with pytest.raises(ve.VerificationFailure) as python_failure:
        ve.verify_json_bytes(raw)
    assert python_failure.value.rule == expected_rule
    assert python_failure.value.path == expected_path

    result = run_node(
        {"mode": "verify", "receipts": [{"name": "bad.json", "b64": b64(raw)}]}
    )
    assert len(result) == 1
    item = result[0]
    assert item["ok"] is False
    error = item["error"]
    assert error["code"] == expected_rule
    assert error["rule"] == expected_rule
    assert error["path"] == expected_path
    serialized_error = json.dumps(error)
    assert secret not in serialized_error
    if expected_rule == "RULE_FORBIDDEN_KEY":
        assert "<unknown_key>" in error["path"]


def test_verifier_mirror_uses_unicode_word_characters_for_code_patterns():
    base = build_demo_receipts("fintech")[0]
    rejected_document = copy.deepcopy(base)
    rejected_document["lanes"]["safe_compliance"]["findings"][0][
        "signal_category"
    ] = "def café(x)"
    rejected_raw = serialize(rejected_document)

    with pytest.raises(ve.VerificationFailure) as python_failure:
        ve.verify_json_bytes(rejected_raw)
    assert python_failure.value.rule == "RULE_FORBIDDEN_DIFF_OR_CODE"
    assert (
        python_failure.value.path
        == "$.lanes.safe_compliance.findings[0].signal_category"
    )

    accepted_document = copy.deepcopy(base)
    accepted_document["lanes"]["safe_compliance"]["findings"][0][
        "signal_category"
    ] = "cafédef x("
    accepted_raw = serialize(accepted_document)
    ve.verify_json_bytes(accepted_raw)

    result = run_node(
        {
            "mode": "verify",
            "receipts": [
                {"name": "rejected.json", "b64": b64(rejected_raw)},
                {"name": "accepted.json", "b64": b64(accepted_raw)},
            ],
            "includeNormalized": False,
        }
    )
    assert result[0]["ok"] is False
    assert result[0]["error"]["code"] == "RULE_FORBIDDEN_DIFF_OR_CODE"
    assert (
        result[0]["error"]["path"]
        == "$.lanes.safe_compliance.findings[0].signal_category"
    )
    assert result[1]["ok"] is True, result[1]


def test_verifier_mirror_refuses_utf8_byte_order_mark():
    _name, raw = demo_receipt_files("fintech")[0]
    bom_raw = b"\xef\xbb\xbf" + raw

    with pytest.raises(ve.VerificationFailure) as python_failure:
        ve.verify_json_bytes(bom_raw)
    assert python_failure.value.rule == "RULE_JSON_PARSE"
    assert python_failure.value.path == "$"

    result = run_node(
        {"mode": "verify", "receipts": [{"name": "bom.json", "b64": b64(bom_raw)}]}
    )
    assert result[0]["ok"] is False
    assert result[0]["error"]["code"] == "RULE_JSON_PARSE"
    assert result[0]["error"]["path"] == "$"


def test_browser_and_python_refuse_duplicate_keys_without_echoing_values():
    document = build_demo_receipts("fintech")[0]
    raw_text = serialize(document).decode("utf-8")
    marker = "SECRET_DUPLICATE_VALUE"
    assert raw_text.startswith("{\n")
    duplicated = raw_text.replace(
        "{\n",
        '{\n  "schema_version": "' + marker + '",\n',
        1,
    ).encode("utf-8")

    with pytest.raises(ve.VerificationFailure) as python_failure:
        ve.verify_json_bytes(duplicated)
    assert python_failure.value.rule == "RULE_JSON_PARSE"
    assert python_failure.value.path == "$"
    assert marker not in str(python_failure.value)

    result = run_node(
        {"mode": "verify", "receipts": [{"name": "dup.json", "b64": b64(duplicated)}]}
    )
    assert result[0]["ok"] is False
    error = result[0]["error"]
    assert error["code"] == "RULE_JSON_PARSE"
    assert error["rule"] == "RULE_JSON_PARSE"
    assert error["path"] == "$"
    assert marker not in json.dumps(error)


@pytest.mark.parametrize("number_text", ["3.0", "3e0", "3E+0"], ids=["fraction", "exponent", "signed-exponent"])
def test_browser_and_python_refuse_non_integer_syntax_for_whole_number_fields(number_text):
    document = build_demo_receipts("fintech")[0]
    raw_text = serialize(document).decode("utf-8")
    assert '"min_contributors_k": 3' in raw_text
    mutated = raw_text.replace(
        '"min_contributors_k": 3',
        '"min_contributors_k": ' + number_text,
        1,
    ).encode("utf-8")

    with pytest.raises(ve.VerificationFailure) as python_failure:
        ve.verify_json_bytes(mutated)
    assert python_failure.value.rule == "RULE_SCHEMA_TYPE"
    assert python_failure.value.path == "$.privacy_policy.min_contributors_k"

    result = run_node(
        {"mode": "verify", "receipts": [{"name": "float-int.json", "b64": b64(mutated)}]}
    )
    assert result[0]["ok"] is False
    error = result[0]["error"]
    assert error["code"] == "RULE_SCHEMA_TYPE"
    assert error["rule"] == "RULE_SCHEMA_TYPE"
    assert error["path"] == "$.privacy_policy.min_contributors_k"


@pytest.mark.parametrize(
    "huge",
    ["9007199254740993", "1" + "0" * 400],
    ids=["over-safe-integer", "over-308-digits"],
)
def test_browser_and_python_accept_large_whole_numbers_in_unbounded_count_fields(huge):
    document = build_demo_receipts("fintech")[0]
    raw_text = serialize(document).decode("utf-8")
    mutated, count = re.subn(
        r'("files_triaged": )\d+',
        lambda match: match.group(1) + huge,
        raw_text,
        count=1,
    )
    assert count == 1
    raw = mutated.encode("utf-8")

    digest = ve.verify_json_bytes(raw)
    assert digest == hashlib.sha256(raw).hexdigest()

    result = run_node(
        {"mode": "verify", "receipts": [{"name": "huge.json", "b64": b64(raw)}]}
    )
    assert result[0]["ok"] is True, result[0]
    assert result[0]["sha256"] == digest


def test_browser_and_python_refuse_oversized_whole_number_outside_bounds():
    document = build_demo_receipts("fintech")[0]
    raw_text = serialize(document).decode("utf-8")
    huge = "1" + "0" * 400
    mutated, count = re.subn(
        r'("window_days": )\d+',
        lambda match: match.group(1) + huge,
        raw_text,
        count=1,
    )
    assert count == 1
    raw = mutated.encode("utf-8")

    with pytest.raises(ve.VerificationFailure) as python_failure:
        ve.verify_json_bytes(raw)
    assert python_failure.value.rule == "RULE_SCHEMA_VALUE"
    assert python_failure.value.path == "$.lanes.oversight.window_days"

    result = run_node(
        {"mode": "verify", "receipts": [{"name": "too-big.json", "b64": b64(raw)}]}
    )
    assert result[0]["ok"] is False
    error = result[0]["error"]
    assert error["code"] == "RULE_SCHEMA_VALUE"
    assert error["rule"] == "RULE_SCHEMA_VALUE"
    assert error["path"] == "$.lanes.oversight.window_days"


def test_browser_strict_parser_keeps_dotted_and_bracket_key_paths_separate():
    source = b'{"a.b":3.0,"a":{"b":3},"c[0]":3.0,"c":[3]}'

    with pytest.raises(ve.VerificationFailure) as python_failure:
        ve.verify_json_bytes(source)
    assert python_failure.value.rule == "RULE_SCHEMA_KEYS"
    assert python_failure.value.path == "$.<unknown_key>"

    result = run_node(
        {"mode": "verify", "receipts": [{"name": "paths.json", "b64": b64(source)}]}
    )
    assert result[0]["ok"] is False
    error = result[0]["error"]
    assert error["code"] == python_failure.value.rule
    assert error["rule"] == python_failure.value.rule
    assert error["path"] == python_failure.value.path


@pytest.mark.parametrize(
    "source",
    [
        b'{"a": 1,}',
        b'{"a": [1,]}',
        b"{'a': 1}",
        b'{"a": 1, // comment\n"b": 2}',
        b"/* comment */ {\"a\": 1}",
        b'{"a": NaN}',
        b'{"a": Infinity}',
        b'{"a": 01}',
        b'{"a": +1}',
        b'{"a": 1.}',
        b'{"a": .5}',
    ],
    ids=[
        "trailing-comma-object",
        "trailing-comma-array",
        "single-quotes",
        "line-comment",
        "block-comment",
        "nan",
        "infinity",
        "leading-zero",
        "leading-plus",
        "trailing-dot",
        "leading-dot",
    ],
)
def test_browser_and_python_reject_non_strict_json(source):
    with pytest.raises(ve.VerificationFailure) as python_failure:
        ve.verify_json_bytes(source)
    assert python_failure.value.rule == "RULE_JSON_PARSE"
    assert python_failure.value.path == "$"

    result = run_node(
        {"mode": "verify", "receipts": [{"name": "strict.json", "b64": b64(source)}]}
    )
    assert result[0]["ok"] is False
    error = result[0]["error"]
    assert error["code"] == "RULE_JSON_PARSE"
    assert error["rule"] == "RULE_JSON_PARSE"
    assert error["path"] == "$"


def test_verifier_mirror_matches_python_nesting_limit():
    shallow = ("[" * 930 + "]" * 930).encode("utf-8")
    deep = ("[" * 1200 + "]" * 1200).encode("utf-8")

    # Python reaches its recursion limit before schema validation for the
    # deeply nested input, while a shallow nested value reaches schema checks.
    with pytest.raises(ve.VerificationFailure) as shallow_python:
        ve.verify_json_bytes(shallow)
    assert shallow_python.value.rule == "RULE_SCHEMA_TYPE"
    with pytest.raises(ve.VerificationFailure) as deep_python:
        ve.verify_json_bytes(deep)
    assert deep_python.value.rule == "RULE_JSON_PARSE"

    result = run_node(
        {
            "mode": "verify",
            "receipts": [
                {"name": "shallow.json", "b64": b64(shallow)},
                {"name": "deep.json", "b64": b64(deep)},
            ],
        }
    )
    assert result[0]["ok"] is False
    assert result[0]["error"]["code"] == "RULE_SCHEMA_TYPE"
    assert result[1]["ok"] is False
    assert result[1]["error"]["code"] == "RULE_JSON_PARSE"


def test_dropped_file_size_is_checked_before_reading():
    result = run_node({"mode": "file_size"})
    assert result["arrayBufferCalled"] is False
    assert result["receipts"] == 0
    assert len(result["errors"]) == 1
    assert result["errors"][0]["code"] == "LOAD_FILE_TOO_LARGE"
    assert result["errors"][0]["path"] == "$"
    assert 900 < result["nestingLimit"] <= 1000


def test_browser_normalization_of_v01_matches_python():
    document = v01_receipt()
    raw = serialize(document)
    digest = ve.verify_json_bytes(raw)
    assert digest == hashlib.sha256(raw).hexdigest()
    python_normalized = normalize_receipt(json.loads(raw.decode("utf-8")))
    result = run_node(
        {
            "mode": "verify",
            "receipts": [{"name": "older.json", "b64": b64(raw)}],
            "includeNormalized": True,
        }
    )
    assert result[0]["ok"] is True, result[0]
    assert result[0]["sha256"] == digest
    assert result[0]["normalized"] == python_normalized


def test_normalize_receipt_in_browser_refuses_incomplete_document():
    result = run_node(
        {
            "mode": "normalize",
            "b64": b64(json.dumps({"schema_version": "0.1.0"}).encode("utf-8")),
        }
    )
    assert result["ok"] is False
    assert result["error"]["code"] == "LOAD_INCOMPLETE_RECEIPT"
    assert result["error"]["path"] == "$"


def test_csv_formula_escapes_and_rfc4180_quoting():
    cells = [
        "=1+1",
        "+cmd",
        "-1",
        "@SUM(A1)",
        "plain",
        "a,b",
        'he said "hi"',
        "line1\nline2",
        "line1\r\nline2",
        "=a,b",
        "",
        " =1+1",
        "\t@SUM(A1)",
        "  +cmd",
        " -1",
        " plain",
    ]
    expected_cells = [
        "'=1+1",
        "'+cmd",
        "'-1",
        "'@SUM(A1)",
        "plain",
        '"a,b"',
        '"he said ""hi"""',
        '"line1\nline2"',
        '"line1\r\nline2"',
        '"\'=a,b"',
        "",
        "' =1+1",
        "'\t@SUM(A1)",
        "'  +cmd",
        "' -1",
        " plain",
    ]
    rows = [["a", "b,c"], ["=x", 'q"z'], ["-1", "line1\nline2"]]
    expected_csv = (
        'a,"b,c"\r\n'
        "'=x,\"q\"\"z\"\r\n"
        "'-1,\"line1\nline2\"\r\n"
    )
    result = run_node({"mode": "csv", "cells": cells, "rows": rows})
    assert result["escaped"] == expected_cells
    assert result["csv"] == expected_csv


def test_csv_export_handles_all_three_lanes_and_suppressed_modules():
    preset_receipts = demo_receipt_files("fintech")[:1]
    result = run_node(
        {
            "mode": "csv_raw",
            "receipts": [{"b64": b64(raw)} for _name, raw in preset_receipts],
        }
    )
    rows = result["rows"]
    assert rows[0] == [
        "timestamp_utc",
        "receipt_sha256",
        "lane",
        "severity",
        "control_or_rule_id",
        "framework_clauses",
        "module_or_manifest",
        "file_path",
        "line_number",
        "metric_summary",
        "deal_consequence_tag",
    ]
    lanes = {row[2] for row in rows[1:]}
    assert lanes == {"safe", "yours", "oversight"}
    suppressed = [row for row in rows if row[4] == "SUPPRESSED"]
    assert suppressed
    for row in suppressed:
        assert row[9] == ""
    csv_text = result["csv"]
    expected_header = ",".join(rows[0]) + "\r\n"
    assert csv_text.startswith(expected_header)
    assert csv_text.endswith("\r\n")
    # The finding cell starts with an email-like value? No value in this demo does;
    # ensure the formula guard is applied anywhere a cell starts with a formula char.
    for row in rows[1:]:
        for cell in row:
            if isinstance(cell, str) and cell and cell[0] in "=+-@":
                raise AssertionError(f"unguarded CSV cell: {cell}")


def test_print_trigger_calls_window_print():
    assert run_node({"mode": "print"}) is True


def test_viewer_js_has_no_unsafe_dom_eval_or_network_primitives():
    source = VIEWER_JS.read_text(encoding="utf-8")
    # The one address-shaped string is the SVG namespace identifier.
    assert source.count('"http://www.w3.org/2000/svg"') == 1
    source = source.replace('"http://www.w3.org/2000/svg"', "")
    forbidden = [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "fetch(",
        "XMLHttpRequest",
        "WebSocket",
        "EventSource",
        "sendBeacon",
        "http://",
        "https://",
        "importScripts",
    ]
    for token in forbidden:
        assert token not in source, token
    assert "createElement" in source
    assert "textContent" in source
    assert 'addEventListener("securitypolicyviolation"' in source
    assert not re.search(r"\burl\s*\(", source.lower())

def test_stripped_script_matches_source_in_node_harness(tmp_path):
    compacted_path = tmp_path / "viewer.stripped.js"
    compacted_path.write_text(strip_asset_lines(VIEWER_JS.read_text(encoding="utf-8")), encoding="utf-8")
    base = build_demo_receipts("fintech")[0]
    poisoned = copy.deepcopy(base)
    poisoned["lanes"]["safe_compliance"]["findings"][0]["signal_category"] = "LOG alice@example.com"
    v01 = serialize(v01_receipt())
    fintech_raws = [raw for _name, raw in demo_receipt_files("fintech")[:2]]
    payloads = [
        {"mode": "sha", "vectors": [{"b64": b64(b"")}, {"b64": b64(b"abc")}, {"b64": b64("FirmSafe ✓".encode("utf-8"))}]},
        {
            "mode": "verify",
            "receipts": [
                {"name": "base.json", "b64": b64(serialize(base))},
                {"name": "poison.json", "b64": b64(serialize(poisoned))},
                {"name": "older.json", "b64": b64(v01)},
            ],
            "includeNormalized": True,
        },
        {"mode": "csv", "cells": ["=1+1", "a,b", "plain"], "rows": [["=x", 'q"z'], ["-1", "line1\nline2"]]},
        {"mode": "csv_raw", "receipts": [{"b64": b64(raw)} for raw in fintech_raws]},
        {"mode": "print"},
        {"mode": "file_size"},
    ]
    for payload in payloads:
        assert run_node(payload, compacted_path) == run_node(payload)

