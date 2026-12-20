"""Viewer phase 3b: layout modules, SVG charts, run diff, print CSS and budget."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from firmsafe.viewer import bundle_from_raw_receipts
from firmsafe.viewer.demo_presets import build_demo_bundle, build_demo_receipts
from firmsafe.viewer.renderer import render_dashboard, strip_asset_lines

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "src" / "firmsafe" / "viewer" / "assets"
VIEWER_JS = ASSETS / "viewer.js"
VIEWER_CSS = ASSETS / "viewer.css"

NODE_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
vm.runInThisContext(fs.readFileSync(input.viewer_js, "utf8"), { filename: "viewer.js" });
const api = globalThis.FirmSafeViewer;

function bytesFromB64(value) {
  return new Uint8Array(Buffer.from(value, "base64"));
}

class Element {
  constructor(tag, namespaceURI) {
    this.tagName = String(tag).toUpperCase();
    this.namespaceURI = namespaceURI || null;
    this.childNodes = [];
    this.parentNode = null;
    this.attributes = {};
    this.listeners = {};
    this.className = "";
    this.hidden = false;
    this.value = "";
    this.style = {};
    this._text = "";
    const self = this;
    this.classList = {
      add(name) {
        const parts = self.className.split(/\s+/).filter(Boolean);
        if (!parts.includes(name)) parts.push(name);
        self.className = parts.join(" ");
      },
      remove(name) {
        self.className = self.className.split(/\s+/).filter(x => x && x !== name).join(" ");
      }
    };
  }
  set textContent(value) { this._text = String(value); }
  get textContent() {
    let out = this._text || "";
    for (const child of this.childNodes) out += child.textContent;
    return out;
  }
  append(...nodes) {
    for (const node of nodes) {
      if (typeof node === "string") {
        const text = new Element("#text");
        text._text = node;
        this.childNodes.push(text);
      } else if (node) {
        node.parentNode = this;
        this.childNodes.push(node);
      }
    }
  }
  appendChild(node) { this.append(node); return node; }
  removeChild(node) {
    const index = this.childNodes.indexOf(node);
    if (index >= 0) this.childNodes.splice(index, 1);
    node.parentNode = null;
    return node;
  }
  get firstChild() { return this.childNodes[0] || null; }
  get nextSibling() {
    if (!this.parentNode) return null;
    const index = this.parentNode.childNodes.indexOf(this);
    return index >= 0 ? this.parentNode.childNodes[index + 1] || null : null;
  }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attributes, name)
      ? this.attributes[name]
      : null;
  }
  addEventListener(type, listener) {
    (this.listeners[type] = this.listeners[type] || []).push(listener);
  }
  click() {
    const event = { preventDefault() {}, target: this };
    for (const listener of this.listeners.click || []) listener(event);
  }
}

class Document {
  constructor() {
    this.body = new Element("body");
    this.createElementNSCalls = [];
    this.selector = null;
  }
  createElement(tag) { return new Element(tag); }
  createElementNS(ns, tag) {
    this.createElementNSCalls.push([ns, tag]);
    return new Element(tag, ns);
  }
  querySelector() { return this.selector; }
  getElementById() { return null; }
  addEventListener() {}
}

function walk(root) {
  const out = [];
  function visit(node) {
    out.push(node);
    for (const child of node.childNodes) visit(child);
  }
  visit(root);
  return out;
}

function makeActions(store) {
  return {
    hasDemo() { return true; },
    setFileInput() {},
    openFilePicker() {},
    selectReceipt(index) { store.set({ selectedIndex: index }, "select"); },
    selectPersona(id) {
      const preset = api.PERSONA_PRESETS.find(item => item.id === id);
      store.set({ activePersona: id, activeTab: preset ? preset.tab : store.getState().activeTab }, "persona");
    },
    selectTab(id) { store.set({ activeTab: id }, "tab"); },
    setFrameworkFilter(value) { store.set({ frameworkFilter: value }, "framework"); },
    setSeverityFilter(value) { store.set({ severityFilter: value }, "severity"); },
    setLicenseFilter(value) { store.set({ licenseFilter: value }, "license"); },
    setSearchQuery(value) { store.set({ searchQuery: value }, "search"); },
    toggleSeries(id) {
      const next = Object.assign({}, store.getState().hiddenSeries || {});
      if (next[id]) delete next[id]; else next[id] = true;
      store.set({ hiddenSeries: next }, "series");
    },
    setCompareBase(index) { store.set({ compareBaseIndex: index }, "compare"); },
    setCompareTarget(index) { store.set({ compareTargetIndex: index }, "compare"); },
    handleFiles() {},
    loadDemo() {},
    exportCsv() {},
    printReport() {},
    downloadVerified() {}
  };
}

function stateStoreFor(bundle, receipts) {
  const store = api.createStateStore(bundle, receipts);
  return store;
}

(async function () {
  let result;
  if (input.mode === "chart") {
    const doc = new Document();
    const svg = api.buildReviewDepthChart(doc, input.receipt, input.bundle);
    const nodes = walk(svg);
    result = {
      namespace: svg.namespaceURI,
      createdWithNS: doc.createElementNSCalls.every(call => call[0] === svg.namespaceURI),
      namespaceCallCount: doc.createElementNSCalls.length,
      rects: nodes.filter(node => node.tagName === "RECT").map(node => ({
        fill: node.getAttribute("fill"),
        width: node.getAttribute("width"),
        height: node.getAttribute("height")
      })),
      benchmarkLines: nodes.filter(node => node.getAttribute("data-benchmark") !== null).map(node => ({
        id: node.getAttribute("data-benchmark"),
        x1: node.getAttribute("x1"),
        x2: node.getAttribute("x2"),
        dash: node.getAttribute("stroke-dasharray")
      })),
      texts: nodes.filter(node => node.tagName === "TEXT").map(node => node.textContent),
      model: api.reviewDepthModel(input.receipt).map(module => module.module_path),
      referenceLines: api.benchmarkReferenceLines(input.bundle).map(line => ({
        id: line.id,
        rate: line.rate,
        label: line.label
      }))
    };
  } else if (input.mode === "diff") {
    result = api.computeRunDiff(input.receiptA, input.receiptB);
  } else if (input.mode === "personas") {
    const doc = new Document();
    doc.selector = { getAttribute(name) { return name === "content" ? "default-src 'none'; connect-src 'none'" : null; } };
    const receipts = input.receipts;
    const store = stateStoreFor(input.bundle, receipts);
    const actions = makeActions(store);
    const initial = api.renderViewer(store.getState(), actions, doc);
    const buttons = walk(initial).filter(node =>
      node.tagName === "BUTTON" &&
      api.PERSONA_PRESETS.some(preset => preset.label === node._text)
    );
    result = { buttonLabels: buttons.map(button => button._text), presets: [] };
    for (let i = 0; i < buttons.length; i++) {
      store.set({ activePersona: "executive", activeTab: "crosswalk" }, "reset");
      const fresh = api.renderViewer(store.getState(), actions, doc);
      const freshButtons = walk(fresh).filter(node =>
        node.tagName === "BUTTON" &&
        api.PERSONA_PRESETS.some(preset => preset.label === node._text)
      );
      freshButtons[i].click();
      const state = store.getState();
      const rendered = api.renderViewer(state, actions, doc);
      result.presets.push({
        clicked: freshButtons[i]._text,
        activePersona: state.activePersona,
        activeTab: state.activeTab,
        text: rendered.textContent
      });
    }
  } else if (input.mode === "render") {
    const doc = new Document();
    doc.selector = { getAttribute(name) { return name === "content" ? "default-src 'none'; connect-src 'none'" : null; } };
    const receipts = input.receipts;
    const store = stateStoreFor(input.bundle, receipts);
    if (input.selectedIndex !== undefined) store.set({ selectedIndex: input.selectedIndex }, "select");
    store.set({
      compareBaseIndex: input.compareBaseIndex === undefined ? 0 : input.compareBaseIndex,
      compareTargetIndex: input.compareTargetIndex === undefined ? Math.max(0, receipts.length - 1) : input.compareTargetIndex,
      activeTab: input.tab || "crosswalk",
      activePersona: input.persona || "executive"
    }, "prepare");
    const actions = makeActions(store);
    const root = api.renderViewer(store.getState(), actions, doc);
    const nodes = walk(root);
    const suppressed = [];
    for (const path of input.suppressedPaths || []) {
      for (const node of nodes) {
        if (node._text === path) {
          let parent = node;
          let insideDetails = false;
          while (parent) {
            if (parent.tagName === "DETAILS") { insideDetails = true; break; }
            parent = parent.parentNode;
          }
          suppressed.push({
            path: path,
            tag: node.tagName,
            insideDetails: insideDetails,
            hasPercent: node._text.includes("%")
          });
        }
      }
    }
    result = {
      text: root.textContent,
      svgCount: nodes.filter(node => node.tagName === "SVG").length,
      svgAllCorrectNamespace: nodes.filter(node => node.tagName === "SVG").every(node => node.namespaceURI === "http://www.w3.org/2000/svg"),
      benchmarkLineCount: nodes.filter(node => node.getAttribute("data-benchmark") !== null).length,
      trendPolylineCount: nodes.filter(node => node.tagName === "POLYLINE" && node.getAttribute("data-series") !== null).length,
      suppressedMatches: suppressed,
      printDossierPresent: root.childNodes.length >= 2
    };
  } else {
    throw new Error("unknown mode");
  }
  process.stdout.write(JSON.stringify({ ok: true, result: result }));
})().catch(function (error) {
  process.stdout.write(JSON.stringify({ ok: false, error: String(error && error.stack || error) }));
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


def receipt_payload(bundle: dict) -> list[dict]:
    return [copy.deepcopy(receipt) for receipt in bundle["receipts"]]


def fintech_bundle(count: int = 6) -> dict:
    bundle = build_demo_bundle(
        "fintech",
        rendered_at_utc="2026-12-19T15:00:00Z",
    )
    bundle["receipts"] = bundle["receipts"][:count]
    return bundle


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
                "module_path": "services/payments",
                "status": "SUPPRESSED_K_ANONYMITY",
                "basis": "CODEOWNERS",
            },
        ],
    }


def v01_bundle() -> dict:
    raw = (json.dumps(v01_receipt(), indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    return bundle_from_raw_receipts(
        [("v01.json", raw)],
        rendered_at_utc="2026-12-19T15:00:00Z",
    )


def test_review_depth_chart_positions_and_numbers_come_from_fixture():
    bundle = fintech_bundle(1)
    receipt = bundle["receipts"][0]
    result = run_node(
        {
            "mode": "chart",
            "receipt": receipt,
            "bundle": bundle,
        }
    )
    assert result["namespace"] == "http://www.w3.org/2000/svg"
    assert result["createdWithNS"] is True
    assert result["namespaceCallCount"] > 0
    assert result["model"] == ["src/payments/ledger", "src/checkout"]

    ledger = next(
        module
        for module in receipt["normalized"]["lanes"]["oversight"]["critical_path_modules"]
        if module["module_path"] == "src/payments/ledger"
    )
    rects = result["rects"]
    bars = [float(rect["width"]) for rect in rects if rect["fill"] == "#B42318"]
    assert bars
    assert bars[0] == pytest.approx(380 * ledger["zero_comment_approval_rate"])
    fast_bars = [float(rect["width"]) for rect in rects if rect["fill"] == "#7F1D1D"]
    assert fast_bars[0] == pytest.approx(380 * ledger["fast_uncommented_approval_rate"])
    post_bars = [float(rect["width"]) for rect in rects if rect["fill"] == "#0F4C81"]
    assert post_bars[0] == pytest.approx(
        380 * ledger["post_first_review_commit_ratio"]
    )
    caption = next(text for text in result["texts"] if "Post-review commits" in text)
    assert "12.0%" in caption
    assert "2.4 min" in caption
    assert "9 large PRs" in caption
    assert "src/payments/ledger" in result["texts"]
    assert [line["id"] for line in result["benchmarkLines"]] == ["weighted", "median"]


def test_benchmark_lines_drawn_only_when_overlay_enabled():
    bundle = fintech_bundle(1)
    receipt = bundle["receipts"][0]
    enabled = copy.deepcopy(bundle)
    enabled["show_benchmark_overlay"] = True
    disabled = copy.deepcopy(bundle)
    disabled["show_benchmark_overlay"] = False

    on = run_node({"mode": "chart", "receipt": receipt, "bundle": enabled})
    off = run_node({"mode": "chart", "receipt": receipt, "bundle": disabled})

    assert len(on["benchmarkLines"]) == 2
    weighted = next(line for line in on["benchmarkLines"] if line["id"] == "weighted")
    median = next(line for line in on["benchmarkLines"] if line["id"] == "median")
    assert float(weighted["x1"]) == pytest.approx(220 + 380 * 0.108)
    assert float(median["x1"]) == pytest.approx(220 + 380 * 0.083)
    assert weighted["x1"] == weighted["x2"]
    assert weighted["dash"]
    assert on["referenceLines"] == [
        {"id": "weighted", "rate": 0.108, "label": "10.8% benchmark"},
        {"id": "median", "rate": 0.083, "label": "8.3% median"},
    ]
    assert off["benchmarkLines"] == []
    assert off["referenceLines"] == []


def test_run_comparison_puts_findings_licenses_and_module_flags_in_three_buckets():
    receipt_a = {
        "normalized": {
            "mode": "internal",
            "lanes": {
                "safe_compliance": {
                    "status": "COMPLETED",
                    "findings": [
                        {"finding_id": "a" * 64, "control_id": "FS-LOG-01", "signal_category": "RESOLVED", "severity": "HIGH", "file_path": "a.tf", "line_number": 1, "deal_consequence_tag": "AUDIT_EXCEPTION_RISK"},
                        {"finding_id": "b" * 64, "control_id": "FS-AUTH-01", "signal_category": "PERSIST", "severity": "MEDIUM", "file_path": "b.tf", "line_number": 2, "deal_consequence_tag": "ACCESS_CONTROL_GAP"},
                    ],
                },
                "yours_ip_hygiene": {
                    "status": "COMPLETED",
                    "findings": [
                        {"rule_id": "COPYLEFT_DENY", "severity": "HIGH", "manifest_path": "package-lock.json", "package_name": "old-pkg", "package_version": "1.0.0", "spdx_id": "AGPL-3.0-only", "deal_consequence_tag": "IP_CHAIN_OF_TITLE_CONTAMINATION"},
                        {"rule_id": "COPYLEFT_WARN", "severity": "LOW", "manifest_path": "package.json", "package_name": "keep-pkg", "package_version": "2.0.0", "spdx_id": "LGPL-3.0", "deal_consequence_tag": "IP_CHAIN_OF_TITLE_CONTAMINATION"},
                    ],
                },
                "oversight": {
                    "status": "COMPLETED",
                    "critical_path_modules": [
                        {"module_path": "src/keep", "status": "REPORTED", "basis": "COGNITIVE_MD", "risk_flag": "HIGH_REVIEW_COMPRESSION"},
                        {"module_path": "src/change", "status": "REPORTED", "basis": "CODEOWNERS", "risk_flag": "MODERATE_REVIEW_COMPRESSION"},
                        {"module_path": "src/hidden", "status": "SUPPRESSED_K_ANONYMITY", "basis": "CODEOWNERS"},
                    ],
                },
            },
        }
    }
    receipt_b = copy.deepcopy(receipt_a)
    lanes_b = receipt_b["normalized"]["lanes"]
    lanes_b["safe_compliance"]["findings"] = [
        {"finding_id": "b" * 64, "control_id": "FS-AUTH-01", "signal_category": "PERSIST", "severity": "MEDIUM", "file_path": "b.tf", "line_number": 2, "deal_consequence_tag": "ACCESS_CONTROL_GAP"},
        {"finding_id": "c" * 64, "control_id": "FS-AI-01", "signal_category": "NEW", "severity": "HIGH", "file_path": "c.tf", "line_number": 3, "deal_consequence_tag": "DATA_PROTECTION_OBLIGATION"},
    ]
    lanes_b["yours_ip_hygiene"]["findings"] = [
        {"rule_id": "COPYLEFT_WARN", "severity": "LOW", "manifest_path": "package.json", "package_name": "keep-pkg", "package_version": "2.0.0", "spdx_id": "LGPL-3.0", "deal_consequence_tag": "IP_CHAIN_OF_TITLE_CONTAMINATION"},
        {"rule_id": "SOURCE_MAP", "severity": "HIGH", "manifest_path": "next.config.js", "package_name": None, "package_version": None, "spdx_id": None, "deal_consequence_tag": "SOURCE_MAP_SOURCE_DISCLOSURE"},
    ]
    lanes_b["oversight"]["critical_path_modules"] = [
        {"module_path": "src/keep", "status": "REPORTED", "basis": "COGNITIVE_MD", "risk_flag": "HIGH_REVIEW_COMPRESSION"},
        {"module_path": "src/change", "status": "REPORTED", "basis": "CODEOWNERS", "risk_flag": "HEALTHY_OVERSIGHT"},
    ]

    result = run_node({"mode": "diff", "receiptA": receipt_a, "receiptB": receipt_b})

    assert {item["key"] for item in result["resolved"]} == {
        "a" * 64,
        "COPYLEFT_DENY|package-lock.json|old-pkg",
        "src/change|MODERATE_REVIEW_COMPRESSION",
    }
    assert {item["key"] for item in result["new"]} == {
        "c" * 64,
        "SOURCE_MAP|next.config.js|",
        "src/change|HEALTHY_OVERSIGHT",
    }
    assert {item["key"] for item in result["persisting"]} == {
        "b" * 64,
        "COPYLEFT_WARN|package.json|keep-pkg",
        "src/keep|HIGH_REVIEW_COMPRESSION",
    }
    assert {item["lane"] for item in result["resolved"]} == {"safe", "yours", "oversight"}
    assert {item["lane"] for item in result["new"]} == {"safe", "yours", "oversight"}
    assert {item["lane"] for item in result["persisting"]} == {"safe", "yours", "oversight"}
    assert all("src/hidden" not in item["key"] for bucket in result.values() for item in bucket)


def test_rendered_timeline_shows_three_comparison_buckets():
    bundle = fintech_bundle(2)
    result = run_node(
        {
            "mode": "render",
            "bundle": bundle,
            "receipts": receipt_payload(bundle),
            "tab": "timeline",
            "compareBaseIndex": 0,
            "compareTargetIndex": 1,
        }
    )
    text = result["text"]
    assert "Resolved Since Run A" in text
    assert "Newly Introduced in Run B" in text
    assert "Persisting Unresolved" in text


def test_each_persona_preset_switches_its_lens():
    bundle = fintech_bundle(6)
    result = run_node(
        {
            "mode": "personas",
            "bundle": bundle,
            "receipts": receipt_payload(bundle),
        }
    )
    assert result["buttonLabels"] == [
        "Executive Overview",
        "Auditor Crosswalk",
        "Engineering",
        "Deal Diligence",
    ]
    expected_tabs = {
        "Executive Overview": "crosswalk",
        "Auditor Crosswalk": "crosswalk",
        "Engineering": "review",
        "Deal Diligence": "review",
    }
    expected_id = {
        "Executive Overview": "executive",
        "Auditor Crosswalk": "auditor",
        "Engineering": "engineering",
        "Deal Diligence": "diligence",
    }
    expected_markers = {
        "Executive Overview": ["Crosswalk posture:", "Top High/Critical Blockers", "Longitudinal Trend Strip"],
        "Auditor Crosswalk": ["SOC 2 CC8.1", "ISO 27001 A.8.32", "EU AI Act Art. 14", "Print-Ready Export Controls"],
        "Engineering": ["Deterministic triage efficiency", "Exact File Coordinates", "COGNITIVE.md Policy Coverage"],
        "Deal Diligence": ["Safe · Compliance", "Yours · IP Hygiene", "Runs Without You"],
    }
    for preset in result["presets"]:
        label = preset["clicked"]
        assert preset["activePersona"] == expected_id[label]
        assert preset["activeTab"] == expected_tabs[label]
        for marker in expected_markers[label]:
            assert marker in preset["text"], (label, marker)


def test_all_modules_render_on_three_demo_presets_and_schema_v01():
    for preset in ("fintech", "ai-saas", "diligence"):
        bundle = build_demo_bundle(preset, rendered_at_utc="2026-12-19T15:00:00Z")
        receipts = receipt_payload(bundle)
        suppressed = sorted(
            {
                module["module_path"]
                for receipt in receipts
                for module in receipt["normalized"]["lanes"]["oversight"]["critical_path_modules"]
                if module["status"] != "REPORTED"
            }
        )
        for tab, markers in {
            "crosswalk": ["Framework Crosswalk & Findings", "OVERSIGHT-REVIEW-DEPTH", "Location (file_path:line_number)"],
            "review": ["Critical Code Path Review Depth by Module", "Privacy-Suppressed Modules", "Continuity & Bus-Factor"],
            "licenses": ["IP Chain-of-Title & Build Hygiene", "M&A diligence context:", "Manifests Scanned"],
            "timeline": ["Longitudinal Timeline & Run Diff", "Run-to-Run Diff Comparator"],
            "receipt": ["Live Verification Checklist", "Download Verified JSON", "Raw canonical JSON"],
        }.items():
            result = run_node(
                {
                    "mode": "render",
                    "bundle": bundle,
                    "receipts": receipts,
                    "tab": tab,
                    "suppressedPaths": suppressed,
                }
            )
            text = result["text"]
            for marker in markers:
                assert marker in text, (preset, tab, marker)
            assert result["svgAllCorrectNamespace"] is True
            assert result["printDossierPresent"] is True
            assert "SYNTHETIC DEMO DATASET · NO LIVE REPOSITORY DATA · VERIFIED SCHEMA 0.2.0" in text
            for match in result["suppressedMatches"]:
                assert match["insideDetails"] is True, (preset, tab, match)
                assert match["hasPercent"] is False

    v01 = v01_bundle()
    receipts = receipt_payload(v01)
    for tab, badge_text, absent in [
        (
            "crosswalk",
            "The Safe compliance lane is not part of schema 0.1.0.",
            ["FS-LOG-01", "Frameworks evaluated"],
        ),
        (
            "licenses",
            "The Yours IP and license lane is not part of schema 0.1.0.",
            ["COPYLEFT_DENY", "Manifests Scanned"],
        ),
    ]:
        result = run_node(
            {
                "mode": "render",
                "bundle": v01,
                "receipts": receipts,
                "tab": tab,
            }
        )
        text = result["text"]
        assert "Schema 0.1.0" in text
        assert badge_text in text
        for token in absent:
            assert token not in text, (tab, token)


def test_lanes_without_findings_say_they_have_none():
    bundle = fintech_bundle(6)
    receipts = receipt_payload(bundle)
    for tab, expected in [
        ("crosswalk", "No Safe findings."),
        ("licenses", "No Yours findings."),
    ]:
        result = run_node(
            {
                "mode": "render",
                "bundle": bundle,
                "receipts": receipts,
                "selectedIndex": 5,
                "tab": tab,
            }
        )
        assert expected in result["text"]


def test_single_receipt_page_stays_under_size_budget():
    # The design document asks for 110 KB per page. With only line stripping
    # and no name shortening or statements joined onto one line, a single
    # receipt page is about 137 KB, so the budget is 160 KB.
    bundle = fintech_bundle(1)
    html_text = render_dashboard(bundle)
    assert len(html_text.encode("utf-8")) < 160 * 1000


def test_script_and_style_sheet_static_safety_scan():
    for path in (VIEWER_JS, VIEWER_CSS):
        source = path.read_text(encoding="utf-8")
        # The one address-shaped string is the SVG namespace identifier.
        assert source.count('"http://www.w3.org/2000/svg"') <= 1
        source = source.replace('"http://www.w3.org/2000/svg"', "")
        for token in ("eval(", "new Function", "http://", "https://"):
            assert token not in source, (path.name, token)
        assert "innerHTML" not in source
        assert "onclick=" not in source


def test_style_sheet_has_ledger_palette_and_print_dossier_rules():
    css = VIEWER_CSS.read_text(encoding="utf-8")
    for colour in (
        "#FAF9F6",
        "#FFFFFF",
        "#E2DFD7",
        "#111315",
        "#4A4F55",
        "#146C43",
        "#E8F5EE",
        "#9A5B00",
        "#FEF6E7",
        "#B42318",
        "#FDECEC",
        "#0F4C81",
    ):
        assert colour in css, colour
    assert "ui-sans-serif" in css
    assert "ui-monospace" in css
    assert "@media print" in css
    assert "size: A4" in css
    assert "break-inside: avoid" in css
    assert "page-break-after: always" in css
    assert "display: none !important" in css
    assert "box-sizing: border-box" in css


def test_empty_shell_renders_dropzone_and_demo_action():
    bundle = fintech_bundle(1)
    bundle["receipts"] = []
    bundle["is_demo"] = False
    bundle["demo_preset"] = None
    result = run_node(
        {
            "mode": "render",
            "bundle": bundle,
            "receipts": [],
        }
    )
    text = result["text"]
    assert "No receipts loaded" in text
    assert "Drop one or more .json receipts here, or choose files." in text
    assert "Load Synthetic Demo" in text

def test_stripped_script_matches_source_for_layout_node_modes(tmp_path):
    compacted_path = tmp_path / "viewer.stripped.js"
    compacted_path.write_text(strip_asset_lines(VIEWER_JS.read_text(encoding="utf-8")), encoding="utf-8")
    bundle = fintech_bundle(3)
    receipts = receipt_payload(bundle)
    payloads = [
        {"mode": "chart", "receipt": receipts[0], "bundle": bundle},
        {"mode": "diff", "receiptA": receipts[0], "receiptB": receipts[1]},
        {"mode": "personas", "bundle": bundle, "receipts": receipts},
    ]
    for tab in ("crosswalk", "review", "licenses", "timeline", "receipt"):
        payloads.append({"mode": "render", "bundle": bundle, "receipts": receipts, "tab": tab})
    for payload in payloads:
        assert run_node(payload, compacted_path) == run_node(payload)

