(function () {
  "use strict";

  // --- 1. cryptoSha256 -----------------------------------------------------
  // SHA-256 over raw receipt bytes: WebCrypto when available, with a pure
  // JavaScript FIPS 180-4 fallback so digests match on every origin.

  const SHA256_ROUND_CONSTANTS = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function toBytes(input) {
    if (input instanceof Uint8Array) {
      return input;
    }
    if (typeof ArrayBuffer !== "undefined" && input instanceof ArrayBuffer) {
      return new Uint8Array(input);
    }
    if (typeof ArrayBuffer !== "undefined" && ArrayBuffer.isView(input)) {
      return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    if (typeof input === "string") {
      return new TextEncoder().encode(input);
    }
    throw new TypeError("receipt data must be bytes");
  }

  function bytesToHex(bytes) {
    let hex = "";
    for (let index = 0; index < bytes.length; index++) {
      const value = bytes[index];
      hex += (value < 16 ? "0" : "") + value.toString(16);
    }
    return hex;
  }

  function rotateRight32(value, shift) {
    return ((value >>> shift) | (value << (32 - shift))) >>> 0;
  }

  function sha256Fallback(input) {
    const data = toBytes(input);
    const dataLength = data.length;
    const bitLength = dataLength * 8;
    const paddedLength = Math.ceil((dataLength + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLength);
    padded.set(data);
    padded[dataLength] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(paddedLength - 8, Math.floor(bitLength / 0x100000000), false);
    view.setUint32(paddedLength - 4, bitLength % 0x100000000, false);
    const state = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];
    const schedule = new Array(64);
    for (let offset = 0; offset < paddedLength; offset += 64) {
      for (let word = 0; word < 16; word++) {
        schedule[word] = view.getUint32(offset + word * 4, false);
      }
      for (let word = 16; word < 64; word++) {
        const first = schedule[word - 15];
        const second = schedule[word - 2];
        const sigma0 = (
          rotateRight32(first, 7) ^
          rotateRight32(first, 18) ^
          (first >>> 3)
        ) >>> 0;
        const sigma1 = (
          rotateRight32(second, 17) ^
          rotateRight32(second, 19) ^
          (second >>> 10)
        ) >>> 0;
        schedule[word] = (
          schedule[word - 16] +
          sigma0 +
          schedule[word - 7] +
          sigma1
        ) >>> 0;
      }
      let workA = state[0];
      let workB = state[1];
      let workC = state[2];
      let workD = state[3];
      let workE = state[4];
      let workF = state[5];
      let workG = state[6];
      let workH = state[7];
      for (let round = 0; round < 64; round++) {
        const sum1 = (
          rotateRight32(workE, 6) ^
          rotateRight32(workE, 11) ^
          rotateRight32(workE, 25)
        ) >>> 0;
        const choose = ((workE & workF) ^ (~workE & workG)) >>> 0;
        const temp1 = (
          workH +
          sum1 +
          choose +
          SHA256_ROUND_CONSTANTS[round] +
          schedule[round]
        ) >>> 0;
        const sum0 = (
          rotateRight32(workA, 2) ^
          rotateRight32(workA, 13) ^
          rotateRight32(workA, 22)
        ) >>> 0;
        const majority = (
          (workA & workB) ^
          (workA & workC) ^
          (workB & workC)
        ) >>> 0;
        const temp2 = (sum0 + majority) >>> 0;
        workH = workG;
        workG = workF;
        workF = workE;
        workE = (workD + temp1) >>> 0;
        workD = workC;
        workC = workB;
        workB = workA;
        workA = (temp1 + temp2) >>> 0;
      }
      const working = [workA, workB, workC, workD, workE, workF, workG, workH];
      for (let index = 0; index < 8; index++) {
        state[index] = (state[index] + working[index]) >>> 0;
      }
    }
    let digest = "";
    for (let index = 0; index < state.length; index++) {
      digest += ("00000000" + state[index].toString(16)).slice(-8);
    }
    return digest;
  }

  async function sha256Hex(input) {
    const bytes = toBytes(input);
    const cryptoApi = typeof globalThis !== "undefined" ? globalThis.crypto : undefined;
    if (cryptoApi && cryptoApi.subtle && typeof cryptoApi.subtle.digest === "function") {
      try {
        const digest = await cryptoApi.subtle.digest("SHA-256", bytes);
        return bytesToHex(new Uint8Array(digest));
      } catch (error) {
        // Fall through to the pure JavaScript implementation.
      }
    }
    return sha256Fallback(bytes);
  }

  const cryptoSha256 = {
    sha256Hex: sha256Hex,
    sha256Fallback: sha256Fallback
  };

  // --- 2. verifyReceiptInBrowser -------------------------------------------
  // In-browser mirror of src/firmsafe/verify_export.py. It verifies the raw
  // receipt bytes and returns a fixed rule code and sanitized path on failure,
  // never a value taken from the receipt.

  const VERIFIER_VERSION = "0.2.0";
  const SCHEMA_VERSION = "0.1.0";
  const SCHEMA_VERSION_V2 = "0.2.0";
  const UNKNOWN_KEY = "<unknown_key>";
  const NOT_IN_SCHEMA_V01 = "NOT_IN_SCHEMA_V01";
  const MAX_RECEIPT_BYTES = 16 * 1024 * 1024;
  // Python 3.11's default recursion limit is 1000; verify_export.py refuses
  // around 993 nested containers once its own call frames are counted.
  const MAX_JSON_NESTING_DEPTH = 993;
  const RULE_CONTROL_CHAR = "RULE_CONTROL_CHAR";
  const RULE_FORBIDDEN_EMAIL = "RULE_FORBIDDEN_EMAIL";
  const RULE_FORBIDDEN_HANDLE = "RULE_FORBIDDEN_HANDLE";
  const RULE_FORBIDDEN_HEX_DIGEST = "RULE_FORBIDDEN_HEX_DIGEST";
  const RULE_FORBIDDEN_DIFF_OR_CODE = "RULE_FORBIDDEN_DIFF_OR_CODE";
  const RULE_JSON_PARSE = "RULE_JSON_PARSE";
  const RULE_SCHEMA_KEYS = "RULE_SCHEMA_KEYS";
  const RULE_SCHEMA_TYPE = "RULE_SCHEMA_TYPE";
  const RULE_SCHEMA_VALUE = "RULE_SCHEMA_VALUE";
  const RULE_FORBIDDEN_SECRET = "RULE_FORBIDDEN_SECRET";
  const RULE_FORBIDDEN_KEY = "RULE_FORBIDDEN_KEY";

  class VerificationFailure extends Error {
    constructor(rule, path) {
      super("rule=" + rule + " path=" + path);
      this.name = "VerificationFailure";
      this.rule = rule;
      this.code = rule;
      this.path = path;
    }
  }

  class ViewerRuntimeError extends Error {
    constructor(code, path, message) {
      super(message || code);
      this.name = "ViewerRuntimeError";
      this.code = code;
      this.rule = code;
      this.path = path || "$";
    }
  }

  function fail(rule, path) {
    throw new VerificationFailure(rule, path);
  }
  function failValue(path) {
    fail(RULE_SCHEMA_VALUE, path);
  }
  function failType(path) {
    fail(RULE_SCHEMA_TYPE, path);
  }

  const ROOT_KEYS = new Set(["schema_version", "generated_at_utc", "window_days", "policy_mode", "privacy_policy", "repo_overview", "critical_path_modules"]);
  const PRIVACY_POLICY_KEYS = new Set(["min_contributors_k", "min_large_prs_n", "contributor_window_days"]);
  const REPO_OVERVIEW_KEYS = new Set(["total_merged_prs_analyzed", "bots_and_excluded_prs_skipped", "critical_path_merged_prs", "critical_path_pr_share_pct"]);
  const MODULE_BASES = new Set(["COGNITIVE_MD", "CODEOWNERS", "BRANCH_RULE", "FILE_TREE", "KEYWORD"]);
  const SUPPRESSED_MODULE_KEYS = new Set(["module_path", "status", "basis"]);
  const REPORTED_MODULE_KEYS = new Set(["module_path", "status", "basis", "large_critical_path_pr_count", "folded_duplicate_pr_count", "zero_comment_approval_rate", "fast_uncommented_approval_rate", "median_last_push_to_approval_min", "post_first_review_commit_ratio", "risk_flag"]);
  const ANY_MODULE_KEYS = new Set([...SUPPRESSED_MODULE_KEYS, ...REPORTED_MODULE_KEYS]);
  const RISK_FLAGS = new Set(["HIGH_REVIEW_COMPRESSION", "MODERATE_REVIEW_COMPRESSION", "HEALTHY_OVERSIGHT"]);
  const SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
  const MODULE_PATH_PATTERN = /^(?!\/)(?!.*\/$)(?!.*\/\/)(?!.*[*?\r\n]).+$/;
  const GENERATED_AT_PATTERN = /^\p{Nd}{4}-\p{Nd}{2}-\p{Nd}{2}T\p{Nd}{2}:\p{Nd}{2}:\p{Nd}{2}Z$/u;
  const SECRET_VALUE_PATTERN = /(?:AKIA|ghp_|glpat-|sk_live_|-----BEGIN)/;
  const WORD_CHAR = "[\\p{L}\\p{N}_]";
  const WORD_START = "(?<![\\p{L}\\p{N}_])";
  const WORD_END = "(?![\\p{L}\\p{N}_])";
  const CODE_START = "(?:@@ |^\\+\\+\\+ |^--- |diff --git|" + WORD_START;
  const DEFINITION_CODE_PATTERN = new RegExp(CODE_START + "def\\s+" + WORD_CHAR + "+\\s*\\(|" + WORD_START + "function\\s+" + WORD_CHAR + "*\\s*\\(|" + WORD_START + "class\\s+" + WORD_CHAR + "+[\\s:(]|" + WORD_START + "SELECT\\s+.+\\s+FROM" + WORD_END + "|[{};])", "mu");
  const DEFINITION_CODE_PATTERN_NO_BRACES = new RegExp(CODE_START + "def\\s+" + WORD_CHAR + "+\\s*\\(|" + WORD_START + "function\\s+" + WORD_CHAR + "*\\s*\\(|" + WORD_START + "class\\s+" + WORD_CHAR + "+[\\s:(]|" + WORD_START + "SELECT\\s+.+\\s+FROM" + WORD_END + "|;)", "mu");
  const V2_CODE_PATTERN = new RegExp(CODE_START + "def\\s+|" + WORD_START + "function\\s+|" + WORD_START + "class\\s+" + WORD_CHAR + "+[\\s:(]|" + WORD_START + "SELECT\\s+|" + WORD_START + "import\\s+|[{};])", "mu");
  const V2_MODULE_PATH_CODE_PATTERN = new RegExp(CODE_START + "def\\s+|" + WORD_START + "function\\s+|" + WORD_START + "class\\s+" + WORD_CHAR + "+[\\s:(]|" + WORD_START + "SELECT\\s+|" + WORD_START + "import\\s+|;)", "mu");
  const FORBIDDEN_RULES_V1 = [
    [RULE_CONTROL_CHAR, /[\r\n]/u],
    [RULE_FORBIDDEN_EMAIL, /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/u],
    [RULE_FORBIDDEN_HANDLE, /(?:^|\s)@[A-Za-z0-9_-]{2,}/u],
    [RULE_FORBIDDEN_HEX_DIGEST, /(?:^|[^0-9a-fA-F])(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?:$|[^0-9a-fA-F])/u],
    [RULE_FORBIDDEN_DIFF_OR_CODE, DEFINITION_CODE_PATTERN]
  ];
  const PLACEHOLDER_PATTERN = /\{([A-Za-z0-9_.-]{1,64})\}/g;
  const MODULE_PARENT_PATTERN = /^\$\.critical_path_modules\[\p{Nd}+\]$/u;
  const V2_ROOT_KEYS = new Set(["schema_version", "generated_at_utc", "scanner_version", "vcs_provider", "run_type", "mode", "policy_mode", "policy_sha256", "frameworks_active", "privacy_policy", "lanes"]);
  const V2_PRIVACY_POLICY_KEYS = new Set(["source_code_persisted", "llm_egress_target", "min_contributors_k", "min_large_prs_n", "contributor_window_days"]);
  const V2_LANES_KEYS = new Set(["safe_compliance", "yours_ip_hygiene", "oversight"]);
  const V2_SAFE_KEYS = new Set(["status", "files_triaged", "files_evaluated_by_llm", "llm_calls_made", "finding_counts", "findings"]);
  const V2_SAFE_COUNT_KEYS = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
  const V2_SAFE_FINDING_KEYS = new Set(["finding_id", "control_id", "signal_category", "severity", "confidence", "module_path", "file_path", "line_number", "framework_clauses", "deal_consequence_tag"]);
  const V2_YOURS_KEYS = new Set(["status", "manifests_scanned", "sbom_used", "finding_counts", "findings"]);
  const V2_YOURS_COUNT_KEYS = new Set(["COPYLEFT_DENY", "COPYLEFT_WARN", "UNKNOWN_LICENSE", "SOURCE_MAP"]);
  const V2_YOURS_FINDING_KEYS = new Set(["rule_id", "severity", "manifest_path", "package_name", "package_version", "spdx_id", "deal_consequence_tag"]);
  const V2_OVERSIGHT_KEYS = new Set(["status", "window_days", "repo_overview", "critical_path_modules", "diligence_continuity"]);
  const V2_REPORTED_MODULE_KEYS = new Set([...REPORTED_MODULE_KEYS, "drift_delta", "concentration_risk"]);
  const V2_ANY_MODULE_KEYS = new Set([...SUPPRESSED_MODULE_KEYS, ...V2_REPORTED_MODULE_KEYS]);
  const V2_DRIFT_KEYS = new Set(["zero_comment_approval_rate_delta", "median_approval_min_delta", "direction"]);
  const V2_CONTINUITY_KEYS = new Set(["single_maintainer_module_count", "unowned_critical_path_module_count", "modules_by_concentration_bucket"]);
  const V2_BUCKET_KEYS = new Set(["under_50_pct", "50_to_79_pct", "80_pct_or_more"]);
  const V2_FRAMEWORKS = new Set(["ISO_27001_2022", "SOC_2", "GDPR", "DORA", "EU_AI_ACT"]);
  const V2_SAFE_STATUSES = new Set(["COMPLETED", "NO_CONTROL_SIGNALS", "DISABLED", "NO_PROVIDER", "FAILED"]);
  const V2_YOURS_RULE_IDS = new Set(["COPYLEFT_DENY", "COPYLEFT_WARN", "UNKNOWN_LICENSE", "EXPOSED_SOURCE_MAP_CONFIG"]);
  const V2_DIRECTIONS = new Set(["IMPROVING", "STABLE", "DEGRADING"]);
  const V2_CONCENTRATION = new Set(["HEALTHY", "MODERATE_CONCENTRATION"]);
  const V2_FORBIDDEN_KEYS = new Set(["patch", "diff", "raw_url", "source", "snippet", "code", "rationale", "author", "username", "reviewer", "email", "commit_sha", "commit_hash", "pr_number", "mr_iid", "title", "body"]);
  const V2_SCANNER_VERSION_PATTERN = /^\p{Nd}+\.\p{Nd}+\.\p{Nd}+$/u;
  const V2_SHA256_PATTERN = /^[0-9a-f]{64}$/u;
  const V2_SCOPED_PACKAGE_PATTERN = /^@[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
  const V2_MODULE_PARENT_PATTERN = /^\$\.lanes\.oversight\.critical_path_modules\[\p{Nd}+\]$/u;
  const V2_SAFE_FINDING_PARENT_PATTERN = /^\$\.lanes\.safe_compliance\.findings\[\p{Nd}+\]$/u;
  const V2_YOURS_FINDING_PARENT_PATTERN = /^\$\.lanes\.yours_ip_hygiene\.findings\[\p{Nd}+\]$/u;
  const V2_FORBIDDEN_RULES = [
    [RULE_CONTROL_CHAR, /[\r\n]/u],
    [RULE_FORBIDDEN_EMAIL, /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/u],
    [RULE_FORBIDDEN_HANDLE, /(?:^|\s)@[A-Za-z0-9_-]{2,}/u],
    [RULE_FORBIDDEN_HEX_DIGEST, /(?:^|[^0-9a-fA-F])(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?:$|[^0-9a-fA-F])/u],
    [RULE_FORBIDDEN_DIFF_OR_CODE, V2_CODE_PATTERN]
  ];

  function setOwnProperty(target, key, value) {
    Object.defineProperty(target, key, { value: value, writable: true, enumerable: true, configurable: true });
  }
  function hasOwnProperty(target, key) {
    return Object.prototype.hasOwnProperty.call(target, key);
  }
  function isDictionary(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }
  function fullMatch(pattern, text) {
    if (typeof text !== "string") return false;
    const match = new RegExp(pattern.source, pattern.flags.replace(/[gmsy]/g, "")).exec(text);
    return match !== null && match.index === 0 && match[0].length === text.length;
  }

  function exceedsNestingDepth(text) {
    let depth = 0;
    let inString = false;
    let escaped = false;
    for (const character of text) {
      if (inString) {
        if (escaped) escaped = false;
        else if (character === "\\") escaped = true;
        else if (character === '"') inString = false;
        continue;
      }
      if (character === '"') {
        inString = true;
      } else if (character === "{" || character === "[") {
        depth += 1;
        if (depth >= MAX_JSON_NESTING_DEPTH) return true;
      } else if (character === "}" || character === "]") {
        depth -= 1;
      }
    }
    return false;
  }

  function decodeUtf8Strict(bytes) {
    if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) fail(RULE_JSON_PARSE, "$");
    try {
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch (error) {
      fail(RULE_JSON_PARSE, "$");
    }
  }

  // Number metadata keyed by a tree of structural path segments (object keys
  // as strings, array indexes as numbers), never by a joined path string, so
  // keys that contain dots or brackets cannot collide. Python json.loads
  // keeps exact integers and parses fractions or exponents as float, which
  // JavaScript cannot tell apart after conversion, so the strict parser
  // records the raw literal for each number.
  let numberMetadata = new Map();

  function recordNumberMetadata(segments, metadata) {
    if (!segments.length) return;
    let branch = numberMetadata;
    for (let position = 0; position < segments.length - 1; position++) {
      const segment = segments[position];
      let next = branch.get(segment);
      if (!(next instanceof Map)) {
        next = new Map();
        branch.set(segment, next);
      }
      branch = next;
    }
    branch.set(segments[segments.length - 1], metadata);
  }

  function numberMetadataAt(segments) {
    if (!segments || !segments.length) return null;
    let branch = numberMetadata;
    for (let position = 0; position < segments.length - 1; position++) {
      branch = branch.get(segments[position]);
      if (!(branch instanceof Map)) return null;
    }
    const leaf = branch.get(segments[segments.length - 1]);
    return leaf && typeof leaf === "object" ? leaf : null;
  }

  function parseJsonStrict(text) {
    const length = text.length;
    let index = 0;
    numberMetadata = new Map();

    function parseFailure() {
      fail(RULE_JSON_PARSE, "$");
    }
    function skipWhitespace() {
      while (index < length) {
        const code = text.charCodeAt(index);
        if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) index++;
        else break;
      }
    }
    function isDigitAt(position) {
      if (position >= length) return false;
      const code = text.charCodeAt(position);
      return code >= 0x30 && code <= 0x39;
    }
    function parseString() {
      const start = index;
      index++;
      while (index < length) {
        const code = text.charCodeAt(index);
        if (code === 0x22) {
          index++;
          try {
            return JSON.parse(text.slice(start, index));
          } catch (error) {
            parseFailure();
          }
        }
        if (code === 0x5c) {
          index += 2;
          continue;
        }
        if (code < 0x20) parseFailure();
        index++;
      }
      parseFailure();
    }
    function expectLiteral(literal) {
      if (text.slice(index, index + literal.length) !== literal) parseFailure();
      index += literal.length;
    }
    function parseNumber(segments) {
      const start = index;
      if (text[index] === "-") index++;
      if (text[index] === "0") {
        index++;
        if (isDigitAt(index)) parseFailure();
      } else if (isDigitAt(index)) {
        while (isDigitAt(index)) index++;
      } else {
        parseFailure();
      }
      let nonInteger = false;
      if (index < length && text[index] === ".") {
        nonInteger = true;
        index++;
        if (!isDigitAt(index)) parseFailure();
        while (isDigitAt(index)) index++;
      }
      if (index < length && (text[index] === "e" || text[index] === "E")) {
        nonInteger = true;
        index++;
        if (index < length && (text[index] === "+" || text[index] === "-")) index++;
        if (!isDigitAt(index)) parseFailure();
        while (isDigitAt(index)) index++;
      }
      const raw = text.slice(start, index);
      recordNumberMetadata(segments, { nonInteger: nonInteger, raw: raw });
      return Number(raw);
    }
    function parseObject(segments) {
      const object = {};
      index++;
      skipWhitespace();
      if (text[index] === "}") {
        index++;
        return object;
      }
      while (true) {
        skipWhitespace();
        if (text[index] !== '"') parseFailure();
        const key = parseString();
        if (hasOwnProperty(object, key)) parseFailure();
        skipWhitespace();
        if (text[index] !== ":") parseFailure();
        index++;
        const value = parseValue(segments.concat([key]));
        setOwnProperty(object, key, value);
        skipWhitespace();
        if (text[index] === ",") {
          index++;
          continue;
        }
        if (text[index] === "}") {
          index++;
          return object;
        }
        parseFailure();
      }
    }
    function parseArray(segments) {
      const array = [];
      index++;
      skipWhitespace();
      if (text[index] === "]") {
        index++;
        return array;
      }
      while (true) {
        const value = parseValue(segments.concat([array.length]));
        array.push(value);
        skipWhitespace();
        if (text[index] === ",") {
          index++;
          continue;
        }
        if (text[index] === "]") {
          index++;
          return array;
        }
        parseFailure();
      }
    }
    function parseValue(segments) {
      skipWhitespace();
      if (index >= length) parseFailure();
      const char = text[index];
      if (char === "{") return parseObject(segments);
      if (char === "[") return parseArray(segments);
      if (char === '"') return parseString();
      if (char === "t") {
        expectLiteral("true");
        return true;
      }
      if (char === "f") {
        expectLiteral("false");
        return false;
      }
      if (char === "n") {
        expectLiteral("null");
        return null;
      }
      if (char === "-" || (char >= "0" && char <= "9")) return parseNumber(segments);
      parseFailure();
    }

    const value = parseValue([]);
    skipWhitespace();
    if (index !== length) parseFailure();
    return value;
  }

  function joinPath(path, key, allowedKeys) {
    return typeof key === "string" && allowedKeys && allowedKeys.has(key) ? path + "." + key : path + "." + UNKNOWN_KEY;
  }

  const CHILD_KEYS_V1 = new Map([
    [ROOT_KEYS, { privacy_policy: PRIVACY_POLICY_KEYS, repo_overview: REPO_OVERVIEW_KEYS, critical_path_modules: ANY_MODULE_KEYS }]
  ]);
  const CHILD_KEYS_V2 = new Map([
    [V2_ROOT_KEYS, { privacy_policy: V2_PRIVACY_POLICY_KEYS, lanes: V2_LANES_KEYS }],
    [V2_LANES_KEYS, { safe_compliance: V2_SAFE_KEYS, yours_ip_hygiene: V2_YOURS_KEYS, oversight: V2_OVERSIGHT_KEYS }],
    [V2_SAFE_KEYS, { finding_counts: V2_SAFE_COUNT_KEYS, findings: V2_SAFE_FINDING_KEYS }],
    [V2_YOURS_KEYS, { finding_counts: V2_YOURS_COUNT_KEYS, findings: V2_YOURS_FINDING_KEYS }],
    [V2_OVERSIGHT_KEYS, { repo_overview: REPO_OVERVIEW_KEYS, critical_path_modules: V2_ANY_MODULE_KEYS, diligence_continuity: V2_CONTINUITY_KEYS }],
    [V2_ANY_MODULE_KEYS, { drift_delta: V2_DRIFT_KEYS }],
    [V2_CONTINUITY_KEYS, { modules_by_concentration_bucket: V2_BUCKET_KEYS }]
  ]);

  function childKeys(table, allowedKeys, key) {
    const mapping = table.get(allowedKeys);
    return mapping && mapping[key] ? mapping[key] : null;
  }

  function stripPlaceholders(text) {
    return [text.replace(PLACEHOLDER_PATTERN, ""), text.replace(PLACEHOLDER_PATTERN, (match, name) => name)];
  }

  function checkString(text, path, rules, options) {
    const settings = options || {};
    const placeholder = !!settings.placeholder;
    const variants = placeholder ? stripPlaceholders(text) : ["", ""];
    for (const entry of rules) {
      const rule = entry[0];
      const pattern = entry[1];
      if ((rule === RULE_FORBIDDEN_HANDLE && settings.allowHandle) || (rule === RULE_FORBIDDEN_HEX_DIGEST && settings.allowHexDigest)) continue;
      let forbidden;
      if (placeholder && rule === RULE_FORBIDDEN_DIFF_OR_CODE) forbidden = settings.codePattern.test(text) || pattern.test(variants[0]) || pattern.test(variants[1]);
      else forbidden = pattern.test(text) || (placeholder && (pattern.test(variants[0]) || pattern.test(variants[1])));
      if (forbidden) fail(rule, path);
    }
    if (!settings.isKey) {
      let secret = SECRET_VALUE_PATTERN.test(text);
      if (placeholder && settings.secretOnVariants) secret = secret || SECRET_VALUE_PATTERN.test(variants[0]) || SECRET_VALUE_PATTERN.test(variants[1]);
      if (secret) fail(RULE_FORBIDDEN_SECRET, path);
    }
  }

  function scanStringsV1(node, path, allowedKeys, placeholderAllowed) {
    if (isDictionary(node)) {
      for (const key of Object.keys(node)) {
        const keyPath = joinPath(path, key, allowedKeys);
        checkString(String(key), keyPath, FORBIDDEN_RULES_V1, { isKey: true });
        const childAllowed = childKeys(CHILD_KEYS_V1, allowedKeys, key);
        const allowsPlaceholder = key === "module_path" && allowedKeys === ANY_MODULE_KEYS && MODULE_PARENT_PATTERN.test(path);
        scanStringsV1(node[key], keyPath, childAllowed, allowsPlaceholder);
      }
    } else if (Array.isArray(node)) {
      node.forEach((item, index) => scanStringsV1(item, path + "[" + index + "]", allowedKeys, false));
    } else if (typeof node === "string") {
      checkString(node, path, FORBIDDEN_RULES_V1, { placeholder: !!placeholderAllowed, codePattern: DEFINITION_CODE_PATTERN_NO_BRACES });
    }
  }

  function scanStringsV2(node, path, allowedKeys, options) {
    const settings = options || {};
    if (isDictionary(node)) {
      for (const key of Object.keys(node)) {
        const keyPath = joinPath(path, key, allowedKeys);
        if (V2_FORBIDDEN_KEYS.has(key.toLowerCase())) fail(RULE_FORBIDDEN_KEY, keyPath);
        checkString(String(key), keyPath, V2_FORBIDDEN_RULES, { isKey: true });
        const childAllowed = childKeys(CHILD_KEYS_V2, allowedKeys, key);
        const modulePathField = key === "module_path" && allowedKeys === V2_ANY_MODULE_KEYS && V2_MODULE_PARENT_PATTERN.test(path);
        const hexDigestField = (allowedKeys === V2_ROOT_KEYS && key === "policy_sha256") || (allowedKeys === V2_SAFE_FINDING_KEYS && key === "finding_id" && V2_SAFE_FINDING_PARENT_PATTERN.test(path));
        const scopedPackageField = key === "package_name" && allowedKeys === V2_YOURS_FINDING_KEYS && V2_YOURS_FINDING_PARENT_PATTERN.test(path);
        scanStringsV2(node[key], keyPath, childAllowed, { placeholder: modulePathField, allowHandle: modulePathField, allowHexDigest: hexDigestField, scopedPackageAllowed: scopedPackageField });
      }
    } else if (Array.isArray(node)) {
      node.forEach((item, index) => scanStringsV2(item, path + "[" + index + "]", allowedKeys, {}));
    } else if (typeof node === "string") {
      const allowHandle = !!settings.allowHandle || (!!settings.scopedPackageAllowed && V2_SCOPED_PACKAGE_PATTERN.test(node));
      checkString(node, path, V2_FORBIDDEN_RULES, { placeholder: !!settings.placeholder, codePattern: V2_MODULE_PATH_CODE_PATTERN, allowHandle: allowHandle, allowHexDigest: !!settings.allowHexDigest, secretOnVariants: true });
    }
  }

  function isIntegerValue(value) {
    return typeof value === "number" && Number.isInteger(value);
  }
  function isNumberValue(value) {
    return typeof value === "number" && Number.isFinite(value);
  }
  function expectDictionary(value, path) {
    if (!isDictionary(value)) failType(path);
    return value;
  }
  function hasSameKeySet(object, expectedKeys) {
    const ownKeys = Object.keys(object);
    return ownKeys.length === expectedKeys.size && ownKeys.every((key) => expectedKeys.has(key));
  }
  function hasAllKeys(value, requiredKeys) {
    if (!isDictionary(value)) return false;
    return Array.from(requiredKeys).every((key) => hasOwnProperty(value, key));
  }
  function expectShape(object, requiredKeys, allowedKeys, path, printableKeys) {
    for (const key of Object.keys(object)) {
      if (!allowedKeys.has(key)) fail(RULE_SCHEMA_KEYS, joinPath(path, key, printableKeys || allowedKeys));
    }
    for (const key of Array.from(requiredKeys).sort()) {
      if (!hasOwnProperty(object, key)) fail(RULE_SCHEMA_KEYS, path + "." + key);
    }
  }
  function expectKeys(object, keys, path, printableKeys) {
    expectShape(object, keys, keys, path, printableKeys);
  }
  function expectInteger(value, path, minimum, maximum, segments) {
    const metadata = numberMetadataAt(segments);
    if (metadata) {
      if (metadata.nonInteger) failType(path);
      let exact;
      try {
        exact = BigInt(metadata.raw);
      } catch (error) {
        failType(path);
      }
      if (minimum !== undefined && minimum !== null && exact < BigInt(minimum)) failValue(path);
      if (maximum !== undefined && maximum !== null && exact > BigInt(maximum)) failValue(path);
      return;
    }
    if (!isIntegerValue(value)) failType(path);
    if ((minimum !== undefined && minimum !== null && value < minimum) || (maximum !== undefined && maximum !== null && value > maximum)) failValue(path);
  }
  function expectNumber(value, path, minimum, maximum) {
    if (!isNumberValue(value)) failType(path);
    if (!(minimum <= value && value <= maximum)) failValue(path);
  }
  function expectText(value, path, maximumLength) {
    const maximum = maximumLength === undefined ? 512 : maximumLength;
    if (typeof value !== "string") failType(path);
    let length = 0;
    for (const character of value) length++;
    if (!(1 <= length && length <= maximum)) failValue(path);
    return value;
  }
  function checkPlainPath(value, path, maximumLength) {
    const maximum = maximumLength === undefined ? 512 : maximumLength;
    if (typeof value !== "string") failType(path);
    let length = 0;
    for (const character of value) length++;
    if (!(1 <= length && length <= maximum) || !fullMatch(MODULE_PATH_PATTERN, value)) failValue(path);
  }
  function expectEnum(value, allowed, path) {
    if (typeof value !== "string" || !allowed.has(value)) failValue(path);
  }
  function expectPattern(value, pattern, path) {
    if (typeof value !== "string" || !fullMatch(pattern, value)) failValue(path);
  }

  const specText = (max) => (value, path) => expectText(value, path, max);
  const specInt = (min, max) => (value, path, segments) => expectInteger(value, path, min, max, segments);
  const specNum = (min, max) => (value, path) => expectNumber(value, path, min, max);
  const specPattern = (pattern) => (value, path) => expectPattern(value, pattern, path);
  const specPath = (max) => (value, path) => checkPlainPath(value, path, max);
  const specEnum = (values) => {
    const set = values instanceof Set ? values : new Set(values);
    return (value, path) => expectEnum(value, set, path);
  };
  const specNullable = (spec) => (value, path, segments) => {
    if (value !== null) spec(value, path, segments);
  };
  const specList = (item) => (value, path, segments) => {
    if (!Array.isArray(value)) failType(path);
    const parentSegments = segments || [];
    value.forEach((entry, index) => item(entry, path + "[" + index + "]", parentSegments.concat([index])));
  };
  function validateFields(object, fields, path, segments) {
    const parentSegments = segments || [];
    for (const field of fields) {
      if (hasOwnProperty(object, field[0]) && object[field[0]] !== undefined) field[1](object[field[0]], path + "." + field[0], parentSegments.concat([field[0]]));
    }
  }
  function specObject(requiredKeys, allowedKeys, fields, printableKeys) {
    const required = requiredKeys instanceof Set ? requiredKeys : new Set(requiredKeys);
    const allowed = allowedKeys instanceof Set ? allowedKeys : required;
    return (value, path, segments) => {
      const object = expectDictionary(value, path);
      expectShape(object, required, allowed, path, printableKeys);
      validateFields(object, fields, path, segments);
      return object;
    };
  }
  function specCounts(keys) {
    return specObject(keys, keys, Array.from(keys).sort().map((key) => [key, specInt(0)]));
  }
  const specBool = (value, path) => {
    if (typeof value !== "boolean") failType(path);
  };

  const PRIVACY_SCHEMA = specObject(PRIVACY_POLICY_KEYS, PRIVACY_POLICY_KEYS, [
    ["min_contributors_k", specInt(3)],
    ["min_large_prs_n", specInt(3)],
    ["contributor_window_days", specInt(90)]
  ]);
  const OVERVIEW_SCHEMA = specObject(REPO_OVERVIEW_KEYS, REPO_OVERVIEW_KEYS, [
    ["total_merged_prs_analyzed", specInt(0)],
    ["bots_and_excluded_prs_skipped", specInt(0)],
    ["critical_path_merged_prs", specInt(0)],
    ["critical_path_pr_share_pct", specNum(0, 100)]
  ]);
  const REPORTED_MODULE_FIELDS = [
    ["large_critical_path_pr_count", specInt(3)],
    ["folded_duplicate_pr_count", specInt(0)],
    ["zero_comment_approval_rate", specNum(0, 1)],
    ["fast_uncommented_approval_rate", specNum(0, 1)],
    ["post_first_review_commit_ratio", specNum(0, 1)],
    ["median_last_push_to_approval_min", specNullable(specNum(0, Infinity))],
    ["risk_flag", specEnum(RISK_FLAGS)]
  ];
  const BASE_MODULE_FIELDS = [["module_path", specPath(256)], ["basis", specEnum(MODULE_BASES)]];
  const SAFE_FINDING_SCHEMA = specObject(V2_SAFE_FINDING_KEYS, V2_SAFE_FINDING_KEYS, [
    ["finding_id", specPattern(V2_SHA256_PATTERN)],
    ["control_id", specText(64)],
    ["signal_category", specText(128)],
    ["severity", specEnum(SEVERITIES)],
    ["confidence", specNum(0, 1)],
    ["module_path", specPath(256)],
    ["file_path", specPath(512)],
    ["line_number", specInt(1)],
    ["framework_clauses", specList(specText(128))],
    ["deal_consequence_tag", specText(128)]
  ]);
  const SAFE_LANE_SCHEMA = specObject(V2_SAFE_KEYS, V2_SAFE_KEYS, [
    ["status", specEnum(V2_SAFE_STATUSES)],
    ["files_triaged", specInt(0)],
    ["files_evaluated_by_llm", specInt(0)],
    ["llm_calls_made", specInt(0)],
    ["finding_counts", specCounts(V2_SAFE_COUNT_KEYS)],
    ["findings", specList(SAFE_FINDING_SCHEMA)]
  ]);
  const YOURS_FINDING_SCHEMA = specObject(V2_YOURS_FINDING_KEYS, V2_YOURS_FINDING_KEYS, [
    ["rule_id", specEnum(V2_YOURS_RULE_IDS)],
    ["severity", specEnum(SEVERITIES)],
    ["manifest_path", specPath(512)],
    ["package_name", specNullable(specText(256))],
    ["package_version", specNullable(specText(256))],
    ["spdx_id", specNullable(specText(128))],
    ["deal_consequence_tag", specText(128)]
  ]);
  const YOURS_LANE_SCHEMA = specObject(V2_YOURS_KEYS, V2_YOURS_KEYS, [
    ["status", specEnum(new Set(["COMPLETED", "DISABLED"]))],
    ["manifests_scanned", specInt(0)],
    ["sbom_used", specBool],
    ["finding_counts", specCounts(V2_YOURS_COUNT_KEYS)],
    ["findings", specList(YOURS_FINDING_SCHEMA)]
  ]);
  const DRIFT_SCHEMA = specObject(["zero_comment_approval_rate_delta", "direction"], V2_DRIFT_KEYS, [
    ["zero_comment_approval_rate_delta", specNum(-1, 1)],
    ["direction", specEnum(V2_DIRECTIONS)],
    ["median_approval_min_delta", specNullable((value, path) => {
      if (!isNumberValue(value)) failType(path);
    })]
  ], V2_DRIFT_KEYS);
  const CONTINUITY_SCHEMA = specObject(V2_CONTINUITY_KEYS, V2_CONTINUITY_KEYS, [
    ["single_maintainer_module_count", specInt(0)],
    ["unowned_critical_path_module_count", specInt(0)],
    ["modules_by_concentration_bucket", specCounts(V2_BUCKET_KEYS)]
  ]);
  const V2_PRIVACY_SCHEMA = specObject(V2_PRIVACY_POLICY_KEYS, V2_PRIVACY_POLICY_KEYS, [
    ["source_code_persisted", (value, path) => {
      if (value !== false) failValue(path);
    }],
    ["llm_egress_target", specText(128)],
    ["min_contributors_k", specInt(3)],
    ["min_large_prs_n", specInt(3)],
    ["contributor_window_days", specInt(90)]
  ]);

  function checkModuleV1(moduleValue, path, segments) {
    const moduleObject = expectDictionary(moduleValue, path);
    if (!hasOwnProperty(moduleObject, "status")) fail(RULE_SCHEMA_KEYS, path + ".status");
    const status = moduleObject.status;
    let allowedKeys;
    if (status === "SUPPRESSED_K_ANONYMITY" || status === "SUPPRESSED_LOW_SAMPLE") allowedKeys = SUPPRESSED_MODULE_KEYS;
    else if (status === "REPORTED") allowedKeys = REPORTED_MODULE_KEYS;
    else {
      for (const key of Object.keys(moduleObject)) {
        if (!ANY_MODULE_KEYS.has(key)) fail(RULE_SCHEMA_KEYS, joinPath(path, key, ANY_MODULE_KEYS));
      }
      failValue(path + ".status");
    }
    expectKeys(moduleObject, allowedKeys, path, ANY_MODULE_KEYS);
    validateFields(moduleObject, BASE_MODULE_FIELDS, path, segments);
    if (allowedKeys !== SUPPRESSED_MODULE_KEYS) validateFields(moduleObject, REPORTED_MODULE_FIELDS, path, segments);
  }

  function checkModuleV2(moduleValue, path, segments) {
    const moduleObject = expectDictionary(moduleValue, path);
    if (!hasOwnProperty(moduleObject, "status")) fail(RULE_SCHEMA_KEYS, path + ".status");
    const status = moduleObject.status;
    let requiredKeys;
    let allowedKeys;
    if (status === "SUPPRESSED_K_ANONYMITY" || status === "SUPPRESSED_LOW_SAMPLE") {
      requiredKeys = SUPPRESSED_MODULE_KEYS;
      allowedKeys = SUPPRESSED_MODULE_KEYS;
    } else if (status === "REPORTED") {
      requiredKeys = REPORTED_MODULE_KEYS;
      allowedKeys = V2_REPORTED_MODULE_KEYS;
    } else {
      for (const key of Object.keys(moduleObject)) {
        if (!V2_ANY_MODULE_KEYS.has(key)) fail(RULE_SCHEMA_KEYS, joinPath(path, key, V2_ANY_MODULE_KEYS));
      }
      failValue(path + ".status");
    }
    expectShape(moduleObject, requiredKeys, allowedKeys, path, V2_ANY_MODULE_KEYS);
    validateFields(moduleObject, BASE_MODULE_FIELDS, path, segments);
    if (status !== "REPORTED") return;
    validateFields(moduleObject, REPORTED_MODULE_FIELDS, path, segments);
    validateFields(moduleObject, [
      ["concentration_risk", specEnum(V2_CONCENTRATION)],
      ["drift_delta", (value, driftPath, driftSegments) => {
        if (value !== null) DRIFT_SCHEMA(value, driftPath, driftSegments);
      }]
    ], path, segments);
  }

  function checkStructureV1(data) {
    const root = expectDictionary(data, "$");
    expectKeys(root, ROOT_KEYS, "$");
    validateFields(root, [
      ["schema_version", (value, path) => {
        if (value !== SCHEMA_VERSION) failValue(path);
      }],
      ["generated_at_utc", specPattern(GENERATED_AT_PATTERN)],
      ["window_days", specInt(1, 366)],
      ["policy_mode", specEnum(["explicit", "heuristic"])],
      ["privacy_policy", PRIVACY_SCHEMA],
      ["repo_overview", OVERVIEW_SCHEMA],
      ["critical_path_modules", specList(checkModuleV1)]
    ], "$", []);
  }

  function checkV2Oversight(data, path, mode, segments) {
    const oversight = expectDictionary(data, path);
    expectKeys(oversight, V2_OVERSIGHT_KEYS, path);
    validateFields(oversight, [
      ["status", specEnum(new Set(["COMPLETED", "DISABLED"]))],
      ["window_days", specInt(1, 366)],
      ["repo_overview", OVERVIEW_SCHEMA],
      ["critical_path_modules", specList(checkModuleV2)],
      ["diligence_continuity", (value, continuityPath, continuitySegments) => {
        if (mode === "internal") {
          if (value !== null) failValue(continuityPath);
        } else {
          if (value === null) failValue(continuityPath);
          CONTINUITY_SCHEMA(value, continuityPath, continuitySegments);
        }
      }]
    ], path, segments);
  }

  function checkStructureV2(data) {
    const root = expectDictionary(data, "$");
    expectKeys(root, V2_ROOT_KEYS, "$");
    validateFields(root, [
      ["schema_version", specEnum([SCHEMA_VERSION_V2])],
      ["generated_at_utc", specPattern(GENERATED_AT_PATTERN)],
      ["scanner_version", specPattern(V2_SCANNER_VERSION_PATTERN)],
      ["vcs_provider", specEnum(["github", "gitlab"])],
      ["run_type", specEnum(["scan", "pr_check", "local_diff"])],
      ["mode", specEnum(["internal", "diligence"])],
      ["policy_mode", specEnum(["cognitive_md", "heuristic"])],
      ["policy_sha256", specPattern(V2_SHA256_PATTERN)],
      ["frameworks_active", (value, path) => {
        if (!Array.isArray(value)) failType(path);
        const seen = new Set();
        value.forEach((framework, index) => {
          if (typeof framework !== "string" || !V2_FRAMEWORKS.has(framework) || seen.has(framework)) failValue(path + "[" + index + "]");
          seen.add(framework);
        });
      }],
      ["privacy_policy", V2_PRIVACY_SCHEMA],
      ["lanes", (value, path, segments) => {
        const lanes = expectDictionary(value, path);
        expectKeys(lanes, V2_LANES_KEYS, path);
        validateFields(lanes, [
          ["safe_compliance", SAFE_LANE_SCHEMA],
          ["yours_ip_hygiene", YOURS_LANE_SCHEMA],
          ["oversight", (oversight, oversightPath, oversightSegments) => checkV2Oversight(oversight, oversightPath, root.mode, oversightSegments)]
        ], path, segments);
      }]
    ], "$", []);
  }

  function verifyReceiptDocument(rawBytes) {
    const bytes = toBytes(rawBytes);
    let parsed;
    try {
      const text = decodeUtf8Strict(bytes);
      if (exceedsNestingDepth(text)) fail(RULE_JSON_PARSE, "$");
      parsed = parseJsonStrict(text);
    } catch (error) {
      if (error instanceof VerificationFailure) throw error;
      fail(RULE_JSON_PARSE, "$");
    }
    try {
      if (isDictionary(parsed) && parsed.schema_version === SCHEMA_VERSION_V2) {
        if (hasSameKeySet(parsed, ROOT_KEYS)) failValue("$.schema_version");
        scanStringsV2(parsed, "$", V2_ROOT_KEYS, {});
        checkStructureV2(parsed);
      } else {
        scanStringsV1(parsed, "$", ROOT_KEYS, false);
        checkStructureV1(parsed);
      }
      return parsed;
    } catch (error) {
      if (error instanceof VerificationFailure) throw error;
      if (error instanceof RangeError) fail(RULE_JSON_PARSE, "$");
      throw error;
    }
  }

  async function verifyReceiptInBrowser(rawBytes) {
    const bytes = toBytes(rawBytes);
    const receiptDocument = verifyReceiptDocument(bytes);
    return { sha256: await cryptoSha256.sha256Hex(bytes), document: receiptDocument, canonical_json: decodeUtf8Strict(bytes) };
  }

  // --- 3. normalizeV01ToV02 ------------------------------------------------
  // Converts older 0.1.0 receipts into the unified lane shape without changing
  // the original canonical_json used for digest verification.

  function deepCopy(value) {
    if (Array.isArray(value)) return value.map(deepCopy);
    if (isDictionary(value)) {
      const result = {};
      for (const key of Object.keys(value)) setOwnProperty(result, key, deepCopy(value[key]));
      return result;
    }
    return value;
  }

  function normalizeV01ToV02(parsed) {
    const privacy = parsed.privacy_policy;
    return {
      schema_version: SCHEMA_VERSION,
      generated_at_utc: parsed.generated_at_utc,
      scanner_version: null,
      vcs_provider: null,
      run_type: null,
      mode: "internal",
      policy_mode: parsed.policy_mode,
      policy_sha256: null,
      frameworks_active: [],
      privacy_policy: { source_code_persisted: false, llm_egress_target: "none", min_contributors_k: privacy.min_contributors_k, min_large_prs_n: privacy.min_large_prs_n, contributor_window_days: privacy.contributor_window_days },
      lanes: {
        safe_compliance: { status: NOT_IN_SCHEMA_V01, files_triaged: 0, files_evaluated_by_llm: 0, llm_calls_made: 0, finding_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }, findings: [] },
        yours_ip_hygiene: { status: NOT_IN_SCHEMA_V01, manifests_scanned: 0, sbom_used: false, finding_counts: { COPYLEFT_DENY: 0, COPYLEFT_WARN: 0, UNKNOWN_LICENSE: 0, SOURCE_MAP: 0 }, findings: [] },
        oversight: { status: "COMPLETED", window_days: parsed.window_days, repo_overview: deepCopy(parsed.repo_overview), critical_path_modules: deepCopy(parsed.critical_path_modules), diligence_continuity: null }
      }
    };
  }

  function normalizeReceipt(parsed) {
    if (!isDictionary(parsed)) throw new ViewerRuntimeError("LOAD_RECEIPT_SHAPE", "$", "receipt root must be a JSON object");
    const version = parsed.schema_version;
    if (version === SCHEMA_VERSION_V2) {
      const lanes = parsed.lanes;
      if (!hasAllKeys(parsed, V2_ROOT_KEYS) || !hasAllKeys(parsed.privacy_policy, V2_PRIVACY_POLICY_KEYS) || !hasAllKeys(lanes, V2_LANES_KEYS) || !hasAllKeys(lanes.safe_compliance, V2_SAFE_KEYS) || !hasAllKeys(lanes.yours_ip_hygiene, V2_YOURS_KEYS) || !hasAllKeys(lanes.oversight, V2_OVERSIGHT_KEYS)) {
        throw new ViewerRuntimeError("LOAD_INCOMPLETE_RECEIPT", "$", "receipt is not a complete schema 0.2.0 receipt");
      }
      return deepCopy(parsed);
    }
    if (version !== SCHEMA_VERSION) throw new ViewerRuntimeError("LOAD_UNSUPPORTED_SCHEMA", "$.schema_version", "receipt schema version is not supported");
    if (!hasAllKeys(parsed, ROOT_KEYS) || !hasAllKeys(parsed.privacy_policy, PRIVACY_POLICY_KEYS) || !hasAllKeys(parsed.repo_overview, REPO_OVERVIEW_KEYS) || !Array.isArray(parsed.critical_path_modules)) {
      throw new ViewerRuntimeError("LOAD_INCOMPLETE_RECEIPT", "$", "receipt is not a complete schema 0.1.0 receipt");
    }
    return normalizeV01ToV02(parsed);
  }

  function sortAndIndexReceipts(receipts) {
    const textOf = (receipt, field, nested) => {
      const value = nested ? receipt && receipt.normalized && receipt.normalized[field] : receipt && receipt[field];
      return typeof value === "string" ? value : "";
    };
    return receipts.slice().sort((left, right) => {
      const leftTime = textOf(left, "generated_at_utc", true);
      const rightTime = textOf(right, "generated_at_utc", true);
      if (leftTime !== rightTime) return leftTime < rightTime ? -1 : 1;
      const leftName = textOf(left, "source_filename", false);
      const rightName = textOf(right, "source_filename", false);
      return leftName === rightName ? 0 : leftName < rightName ? -1 : 1;
    }).map((receipt, index) => Object.assign({}, receipt, { receipt_index: index }));
  }

  async function buildReceiptFromBytes(sourceFilename, rawBytes) {
    const bytes = toBytes(rawBytes);
    if (bytes.length > MAX_RECEIPT_BYTES) throw new ViewerRuntimeError("LOAD_FILE_TOO_LARGE", "$", "receipt file exceeds the 16 MiB size limit");
    const verified = await verifyReceiptInBrowser(bytes);
    return {
      receipt_index: 0,
      sha256: verified.sha256,
      verifier_version: VERIFIER_VERSION,
      source_filename: typeof sourceFilename === "string" && sourceFilename ? sourceFilename : "receipt.json",
      canonical_json: verified.canonical_json,
      normalized: normalizeReceipt(verified.document),
      is_demo: false,
      demo_preset: null
    };
  }

  function normalizeError(error, filename) {
    const code = error && typeof error.code === "string" && error.code ? error.code : error && typeof error.rule === "string" && error.rule ? error.rule : "RULE_UNEXPECTED";
    const path = error && typeof error.path === "string" && error.path ? error.path : "$";
    return { code: code, rule: code, path: path, filename: typeof filename === "string" ? filename : "" };
  }

  function getDemoReceiptsFromBundle(bundle) {
    if (!bundle || typeof bundle !== "object") return [];
    for (const demo of [bundle.demo_bundle, bundle.synthetic_demo]) {
      if (demo && typeof demo === "object") {
        if (Array.isArray(demo.receipts)) return demo.receipts;
        if (Array.isArray(demo)) return demo;
      }
    }
    return Array.isArray(bundle.demo_receipts) ? bundle.demo_receipts : [];
  }

  function getDemoPresetFromBundle(bundle) {
    if (!bundle || typeof bundle !== "object") return null;
    for (const demo of [bundle.demo_bundle, bundle.synthetic_demo]) {
      if (demo && typeof demo === "object" && typeof demo.demo_preset === "string") return demo.demo_preset;
    }
    return typeof bundle.demo_preset === "string" ? bundle.demo_preset : null;
  }

  async function prepareEmbeddedReceipts(receipts, options) {
    const settings = options || {};
    const preparedReceipts = [];
    const errors = [];
    for (let index = 0; index < receipts.length; index++) {
      const raw = receipts[index];
      const filename = raw && typeof raw.source_filename === "string" && raw.source_filename ? raw.source_filename : "receipt-" + (index + 1) + ".json";
      try {
        if (!raw || typeof raw !== "object" || typeof raw.canonical_json !== "string") throw new ViewerRuntimeError("LOAD_INCOMPLETE_RECEIPT", "$", "embedded receipt is missing canonical JSON");
        const bytes = new TextEncoder().encode(raw.canonical_json);
        const documentValue = verifyReceiptDocument(bytes);
        const digest = await cryptoSha256.sha256Hex(bytes);
        if (typeof raw.sha256 !== "string" || raw.sha256 !== digest) fail("RULE_DIGEST_MISMATCH", "$");
        const isDemo = settings.isDemo !== undefined ? !!settings.isDemo : !!raw.is_demo;
        const demoPreset = settings.demoPreset !== undefined && settings.demoPreset !== null ? settings.demoPreset : typeof raw.demo_preset === "string" ? raw.demo_preset : null;
        preparedReceipts.push({
          receipt_index: preparedReceipts.length,
          sha256: digest,
          verifier_version: typeof raw.verifier_version === "string" && raw.verifier_version ? raw.verifier_version : VERIFIER_VERSION,
          source_filename: filename,
          canonical_json: raw.canonical_json,
          normalized: normalizeReceipt(documentValue),
          is_demo: isDemo,
          demo_preset: demoPreset
        });
      } catch (error) {
        errors.push(normalizeError(error, filename));
      }
    }
    return { receipts: preparedReceipts, errors: errors };
  }

  // --- 4. stateStore -------------------------------------------------------
  // Application state and pure DOM re-render notifications. All element
  // content is set with createElement and textContent.

  function createStateStore(bundle, initialReceipts) {
    const state = {
      bundle: bundle && typeof bundle === "object" ? bundle : {},
      receipts: sortAndIndexReceipts(Array.isArray(initialReceipts) ? initialReceipts : []),
      selectedIndex: 0,
      compareBaseIndex: 0,
      activePersona: "executive",
      activeTab: "crosswalk",
      frameworkFilter: null,
      severityFilter: null,
      searchQuery: "",
      cspViolations: 0,
      errors: []
    };
    const listeners = [];
    const notify = (reason) => listeners.slice().forEach((listener) => listener(state, reason || "update"));
    const clampSelection = () => {
      if (state.selectedIndex >= state.receipts.length) state.selectedIndex = Math.max(0, state.receipts.length - 1);
      if (state.compareBaseIndex >= state.receipts.length) state.compareBaseIndex = 0;
    };
    const replaceReceipts = (receipts, reason) => {
      state.receipts = sortAndIndexReceipts(receipts);
      clampSelection();
      notify(reason);
    };
    return {
      getState: () => state,
      subscribe: (listener) => {
        if (typeof listener === "function") listeners.push(listener);
        return () => {
          const index = listeners.indexOf(listener);
          if (index >= 0) listeners.splice(index, 1);
        };
      },
      set: (patch, reason) => {
        if (patch && typeof patch === "object") Object.assign(state, patch);
        notify(reason);
      },
      setReceipts: (receipts, reason) => replaceReceipts(Array.isArray(receipts) ? receipts : [], reason),
      addReceipts: (receipts, reason) => replaceReceipts(state.receipts.concat(Array.isArray(receipts) ? receipts : []), reason),
      setErrors: (errors, reason) => {
        state.errors = Array.isArray(errors) ? errors.slice() : [];
        notify(reason);
      },
      addCspViolation: (reason) => {
        state.cspViolations += 1;
        notify(reason || "csp-violation");
      }
    };
  }

  const stateStore = { createStateStore: createStateStore, sortAndIndexReceipts: sortAndIndexReceipts };

  // --- 5. layout, charts and print dossier --------------------------------
  // The layout phase renders Modules 1 to 7 of the viewer design document.
  // Every receipt, catalog and filename value is written with textContent or
  // a form value property. SVG nodes are created with createElementNS and all
  // text inside charts is assigned through textContent.

  // Name of the SVG XML namespace, required by createElementNS. It is spelled
  // like an address but is only an identifier: nothing is ever requested from it.
  const SVG_NAMESPACE = "http://www.w3.org/2000/svg";
  const DEMO_RIBBON_TEXT = "SYNTHETIC DEMO DATASET · NO LIVE REPOSITORY DATA · VERIFIED SCHEMA 0.2.0";
  const SCHEMA_V01_BADGE_TEXT = "Schema 0.1.0 · Oversight-only receipt";
  const FRAMEWORK_DEFINITIONS = [
    { id: "ISO_27001_2022", label: "ISO 27001:2022" },
    { id: "SOC_2", label: "SOC 2" },
    { id: "GDPR", label: "GDPR" },
    { id: "DORA", label: "DORA" },
    { id: "EU_AI_ACT", label: "EU AI Act" }
  ];
  const PERSONA_PRESETS = [
    { id: "executive", label: "Executive Overview", tab: "crosswalk" },
    { id: "auditor", label: "Auditor Crosswalk", tab: "crosswalk" },
    { id: "engineering", label: "Engineering", tab: "review" },
    { id: "diligence", label: "Deal Diligence", tab: "review" }
  ];
  const TAB_DEFINITIONS = [
    { id: "crosswalk", label: "Crosswalk & Compliance" },
    { id: "review", label: "Review Depth" },
    { id: "licenses", label: "IP & Licenses" },
    { id: "timeline", label: "Drift Timeline & Diff" },
    { id: "receipt", label: "Cryptographic Receipt & Verifier" }
  ];
  const VERIFICATION_GATES = [
    "Schema structure and allowed keys",
    "Forbidden key denylist scan",
    "Email, handle, secret prefix and digest scan",
    "Privacy floors (k >= 3, N >= 3) and suppression rules",
    "SHA-256 digest matches canonical JSON bytes"
  ];
  const RISK_FLAG_RANK = { HIGH_REVIEW_COMPRESSION: 0, MODERATE_REVIEW_COMPRESSION: 1, HEALTHY_OVERSIGHT: 2 };
  const RISK_FLAG_FILL = { HIGH_REVIEW_COMPRESSION: "#B42318", MODERATE_REVIEW_COMPRESSION: "#9A5B00", HEALTHY_OVERSIGHT: "#146C43" };
  const RISK_FLAG_DARK_FILL = { HIGH_REVIEW_COMPRESSION: "#7F1D1D", MODERATE_REVIEW_COMPRESSION: "#5C3700", HEALTHY_OVERSIGHT: "#0B4A2E" };
  const OVERSIGHT_FRAMEWORK_CLAUSES = { ISO_27001_2022: "A.8.32", SOC_2: "CC8.1", EU_AI_ACT: "Art. 14" };
  const LANE_LABELS = { safe: "Safe", yours: "Yours", oversight: "Oversight" };

  function createUi(documentRef) {
    function make(tagName, className, text) {
      const node = documentRef.createElement(tagName);
      if (className) node.className = className;
      if (text !== undefined && text !== null) node.textContent = String(text);
      return node;
    }
    function add(parent, tagName, className, text) {
      const node = make(tagName, className, text);
      if (parent) parent.appendChild(node);
      return node;
    }
    function attrs(node, attributes) {
      for (const name of Object.keys(attributes)) {
        if (attributes[name] !== undefined && attributes[name] !== null) node.setAttribute(name, String(attributes[name]));
      }
      return node;
    }
    const ui = {
      make: make,
      add: add,
      attrs: attrs,
      on: (node, type, handler) => node.addEventListener(type, handler),
      button: (parent, label, className, onClick, attributes) => {
        const node = make("button", className || "action-button", label);
        node.type = "button";
        if (attributes) attrs(node, attributes);
        ui.on(node, "click", (event) => {
          if (event && typeof event.preventDefault === "function") event.preventDefault();
          onClick(event);
        });
        if (parent) parent.appendChild(node);
        return node;
      },
      svg: (parent, tagName, attributes, text) => {
        const node = documentRef.createElementNS(SVG_NAMESPACE, tagName);
        if (attributes) attrs(node, attributes);
        if (text !== undefined && text !== null) node.textContent = String(text);
        if (parent) parent.appendChild(node);
        return node;
      },
      table: (columns, tableClassName, headerClassName) => {
        const node = make("table", tableClassName);
        const headRow = add(add(node, "thead"), "tr");
        for (const column of columns) add(headRow, "th", headerClassName || "table-header-cell", column);
        return { node: node, headRow: headRow, body: add(node, "tbody") };
      },
      option: (select, value, text) => {
        const option = add(select, "option", null, text);
        option.value = String(value);
        return option;
      },
      clear: (node) => {
        while (node.firstChild) node.removeChild(node.firstChild);
      }
    };
    for (const tagName of ["div", "span", "p", "h1", "h2", "h3", "h4", "li", "ul", "strong", "code", "pre", "summary", "details", "label", "select", "td", "th", "tr", "dt", "dd", "dl", "section", "article", "header", "nav", "br", "input", "textarea"]) {
      ui[tagName] = (parent, className, text) => add(parent, tagName, className, text);
    }
    ui.cell = (row, className, text) => add(row, "td", className, text);
    return ui;
  }

  // Module 1: Top Trust Bar & Persona Lens Switcher
  // Trust pill, mode badge, CSP popover, run selector and persona presets.

  function getSelectedReceipt(state) {
    return state.receipts && state.receipts.length ? state.receipts[Math.max(0, Math.min(state.selectedIndex, state.receipts.length - 1))] : null;
  }
  function getReceiptLanes(receipt) {
    return (receipt && receipt.normalized && receipt.normalized.lanes) || {};
  }
  function isSchemaV01Receipt(receipt) {
    const safeLane = getReceiptLanes(receipt).safe_compliance;
    return !!(safeLane && safeLane.status === NOT_IN_SCHEMA_V01);
  }
  function getOversightLane(receipt) {
    const lane = getReceiptLanes(receipt).oversight;
    return lane && typeof lane === "object" ? lane : {};
  }
  function getOversightModules(receipt) {
    const modules = getOversightLane(receipt).critical_path_modules;
    return Array.isArray(modules) ? modules : [];
  }
  function getReportedModules(receipt) {
    return getOversightModules(receipt).filter((moduleValue) => moduleValue && moduleValue.status === "REPORTED");
  }
  function getSuppressedModules(receipt) {
    return getOversightModules(receipt).filter((moduleValue) => moduleValue && moduleValue.status && moduleValue.status !== "REPORTED");
  }
  function getFrameworkLabel(frameworkId) {
    const found = FRAMEWORK_DEFINITIONS.find((entry) => entry.id === frameworkId);
    return found ? found.label : String(frameworkId);
  }
  function getActiveFrameworks(receipt) {
    const normalized = (receipt && receipt.normalized) || {};
    return Array.isArray(normalized.frameworks_active) ? normalized.frameworks_active : [];
  }
  function formatPercent(value, places) {
    return typeof value === "number" && isFinite(value) ? (value * 100).toFixed(places === undefined ? 1 : places) + "%" : "—";
  }
  function formatSignedPercent(value, places) {
    if (typeof value !== "number" || !isFinite(value)) return "—";
    const percentage = value * 100;
    return (percentage > 0 ? "+" : "") + percentage.toFixed(places === undefined ? 1 : places) + "%";
  }
  function formatDateStamp(timestamp) {
    return typeof timestamp === "string" && timestamp ? timestamp.slice(0, 10) : "—";
  }
  function verificationLine(receipt) {
    const normalized = (receipt && receipt.normalized) || {};
    return "[FIRMSAFE-VERIFY-PASS] verifier=" + (receipt && receipt.verifier_version ? receipt.verifier_version : "unknown") + " schema=" + (normalized.schema_version || "unknown") + " mode=" + (normalized.mode || "unknown") + " sha256=" + (receipt && receipt.sha256 ? receipt.sha256 : "");
  }

  function copyTextToClipboard(text, documentRef) {
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        const result = navigator.clipboard.writeText(text);
        if (result && typeof result.catch === "function") result.catch(() => {});
        return true;
      }
    } catch (error) {
      // Fall through to the selection-based clipboard fallback.
    }
    try {
      if (documentRef && documentRef.body && typeof documentRef.execCommand === "function") {
        const textArea = documentRef.createElement("textarea");
        textArea.value = text;
        if (typeof textArea.setAttribute === "function") textArea.setAttribute("readonly", "");
        if (typeof documentRef.body.appendChild === "function") documentRef.body.appendChild(textArea);
        if (typeof textArea.select === "function") textArea.select();
        const copied = documentRef.execCommand("copy");
        if (typeof documentRef.body.removeChild === "function") documentRef.body.removeChild(textArea);
        return !!copied;
      }
    } catch (error) {
      return false;
    }
    return false;
  }

  function readContentSecurityPolicyText(documentRef) {
    let metaElement = documentRef && typeof documentRef.querySelector === "function" ? documentRef.querySelector('meta[http-equiv="Content-Security-Policy"]') : null;
    if (!metaElement && documentRef && typeof documentRef.getElementsByTagName === "function") {
      const metaElements = documentRef.getElementsByTagName("meta");
      for (const entry of metaElements) {
        const httpEquiv = typeof entry.getAttribute === "function" ? entry.getAttribute("http-equiv") : entry["http-equiv"];
        if (httpEquiv && String(httpEquiv).toLowerCase() === "content-security-policy") {
          metaElement = entry;
          break;
        }
      }
    }
    if (!metaElement) return "Content-Security-Policy meta tag unavailable";
    const content = typeof metaElement.getAttribute === "function" ? metaElement.getAttribute("content") : metaElement.content;
    return content ? String(content) : "Content-Security-Policy meta tag is empty";
  }

  function renderHeader(state, documentRef, actions) {
    const ui = createUi(documentRef);
    const header = ui.make("header", "report-header");
    const receipts = state.receipts || [];
    if ((state.bundle && state.bundle.is_demo) || receipts.some((receipt) => receipt && receipt.is_demo)) ui.div(header, "synthetic-demo-ribbon", DEMO_RIBBON_TEXT);
    const selectedReceipt = getSelectedReceipt(state);
    const trustRow = ui.div(header, "status-badges trust-bar");
    const badge = ui.div(trustRow, "verification-badge");
    if (selectedReceipt) {
      ui.span(badge, "verification-status", "[FIRMSAFE-VERIFY-PASS]");
      ui.span(badge, "verification-digest", " sha256: " + String(selectedReceipt.sha256 || "").slice(0, 12) + "…");
      ui.button(badge, "Copy", "verification-copy-button", () => copyTextToClipboard(verificationLine(selectedReceipt), documentRef));
    } else {
      ui.span(badge, "verification-status", "No verified receipt loaded");
    }
    const modeBadge = ui.div(trustRow, "mode-badge", "Mode: —");
    if (selectedReceipt) {
      const normalized = selectedReceipt.normalized || {};
      const policy = normalized.privacy_policy || {};
      modeBadge.textContent = "Mode: " + String(normalized.mode || "—").toUpperCase() + " (k>=" + policy.min_contributors_k + ",N>=" + policy.min_large_prs_n + ")";
    }
    let popover = null;
    const cspBadge = ui.button(trustRow, "Zero-Egress CSP Locked · " + state.cspViolations + " violations", "csp-status-badge " + (state.cspViolations > 0 ? "csp-status-violated" : "csp-status-clean"), () => {
      if (popover) {
        popover.hidden = !popover.hidden;
        cspBadge.setAttribute("aria-expanded", popover.hidden ? "false" : "true");
      }
    }, { "aria-expanded": "false" });
    popover = ui.div(header, "csp-popover");
    popover.hidden = true;
    ui.div(popover, "csp-popover-title", "Content-Security-Policy meta");
    ui.pre(popover, "csp-meta-text", readContentSecurityPolicyText(documentRef));
    ui.p(popover, "csp-popover-line", state.cspViolations + " CSP violations recorded");
    ui.p(popover, "csp-popover-line", "Open DevTools Network and reload to confirm zero outbound requests.");
    const titleRow = ui.div(header, "report-title-row");
    ui.h1(titleRow, "report-title", state.bundle && typeof state.bundle.report_title === "string" ? state.bundle.report_title : "FirmSafe Verification & Governance Report");
    const actionsRow = ui.div(titleRow, "header-actions");
    if (receipts.length) {
      const runSelect = ui.select(ui.label(actionsRow, "run-selector-label", "Run"), "run-selector");
      runSelect.setAttribute("aria-label", "Run selector");
      receipts.forEach((receipt, index) => ui.option(runSelect, index, String(receipt.source_filename || "receipt") + " · " + String((receipt.normalized || {}).generated_at_utc || "")));
      runSelect.value = String(Math.max(0, Math.min(state.selectedIndex, receipts.length - 1)));
      ui.on(runSelect, "change", () => actions.selectReceipt(Number(runSelect.value)));
    }
    ui.button(actionsRow, "+ Add / Compare JSON", "action-button", () => actions.openFilePicker());
    if (receipts.length === 0 && actions.hasDemo()) ui.button(actionsRow, "Load Synthetic Demo", "action-button action-button-primary", () => actions.loadDemo());
    if (receipts.length) {
      ui.button(actionsRow, "Export CSV", "action-button", () => actions.exportCsv());
      ui.button(actionsRow, "Print Auditor PDF", "action-button", () => actions.printReport());
    }
    const fileInput = ui.make("input", "file-input viewer-file-input-hidden");
    fileInput.type = "file";
    fileInput.accept = ".json,application/json";
    fileInput.multiple = true;
    ui.on(fileInput, "change", () => {
      const files = Array.from(fileInput.files || []);
      fileInput.value = "";
      actions.handleFiles(files);
    });
    actionsRow.appendChild(fileInput);
    actions.setFileInput(fileInput);
    return header;
  }

  function renderPersonaBar(state, documentRef, actions) {
    const ui = createUi(documentRef);
    const bar = ui.attrs(ui.make("section", "persona-bar"), { role: "group", "aria-label": "Persona lens bar" });
    ui.span(bar, "persona-label", "Persona Lens");
    for (const preset of PERSONA_PRESETS) {
      const active = state.activePersona === preset.id;
      ui.button(bar, preset.label, "persona-button" + (active ? " persona-button-active" : ""), () => actions.selectPersona(preset.id), { "aria-pressed": active ? "true" : "false" });
    }
    return bar;
  }

  // Module 2: Executive 4-Card KPI Strip (With Inline SVG Sparklines)
  // Per-lane metrics and 120x24 inline SVG sparklines for multi-run data.

  function weightedModuleRate(receipt, ratePropertyName) {
    let total = 0;
    let totalWeight = 0;
    for (const moduleValue of getReportedModules(receipt)) {
      const rate = moduleValue[ratePropertyName];
      if (typeof rate === "number" && isFinite(rate)) {
        const weight = typeof moduleValue.large_critical_path_pr_count === "number" && moduleValue.large_critical_path_pr_count > 0 ? moduleValue.large_critical_path_pr_count : 1;
        total += rate * weight;
        totalWeight += weight;
      }
    }
    return totalWeight > 0 ? total / totalWeight : null;
  }
  function getSafeFindingCounts(receipt) {
    if (isSchemaV01Receipt(receipt)) return null;
    const counts = (getReceiptLanes(receipt).safe_compliance || {}).finding_counts || {};
    return { CRITICAL: counts.CRITICAL || 0, HIGH: counts.HIGH || 0, MEDIUM: counts.MEDIUM || 0, LOW: counts.LOW || 0 };
  }
  function getYoursFindingCounts(receipt) {
    if (isSchemaV01Receipt(receipt)) return null;
    const counts = (getReceiptLanes(receipt).yours_ip_hygiene || {}).finding_counts || {};
    return { COPYLEFT_DENY: counts.COPYLEFT_DENY || 0, COPYLEFT_WARN: counts.COPYLEFT_WARN || 0, UNKNOWN_LICENSE: counts.UNKNOWN_LICENSE || 0, SOURCE_MAP: counts.SOURCE_MAP || 0 };
  }
  function getSafeHighCriticalCount(receipt) {
    const counts = getSafeFindingCounts(receipt);
    return counts ? counts.CRITICAL + counts.HIGH : null;
  }
  function getYoursBlockerCount(receipt) {
    const counts = getYoursFindingCounts(receipt);
    return counts ? counts.COPYLEFT_DENY + counts.COPYLEFT_WARN + counts.UNKNOWN_LICENSE + counts.SOURCE_MAP : null;
  }
  function getNetDriftDelta(receipt) {
    let total = 0;
    let count = 0;
    for (const moduleValue of getReportedModules(receipt)) {
      const drift = moduleValue.drift_delta;
      if (drift && typeof drift === "object" && typeof drift.zero_comment_approval_rate_delta === "number" && isFinite(drift.zero_comment_approval_rate_delta)) {
        total += drift.zero_comment_approval_rate_delta;
        count += 1;
      }
    }
    if (!count) return null;
    const delta = total / count;
    return { delta: delta, direction: delta > 0 ? "DEGRADING" : delta < 0 ? "IMPROVING" : "STABLE" };
  }
  function getControlPosture(receipt, catalog) {
    const activeFrameworks = getActiveFrameworks(receipt);
    const entries = catalog && typeof catalog === "object" ? catalog : {};
    const relevant = Object.keys(entries).filter((controlId) => {
      const entry = entries[controlId];
      if (!entry || (entry.lane && entry.lane !== "safe")) return false;
      const mapped = entry.frameworks || {};
      return !activeFrameworks.length || activeFrameworks.some((frameworkId) => hasOwnProperty(mapped, frameworkId));
    });
    const safeLane = getReceiptLanes(receipt).safe_compliance || {};
    const affectedControls = {};
    for (const finding of Array.isArray(safeLane.findings) ? safeLane.findings : []) {
      if (typeof finding.control_id === "string" && finding.control_id) affectedControls[finding.control_id] = true;
    }
    const affected = relevant.filter((controlId) => affectedControls[controlId]).length;
    return { frameworks: activeFrameworks, total: relevant.length, clean: Math.max(0, relevant.length - affected), withFindings: affected };
  }
  function getKpiSeries(receipts, seriesId) {
    return receipts.map((receipt) => {
      if (seriesId === "safe_high_critical") return getSafeHighCriticalCount(receipt);
      if (seriesId === "yours_blockers") return getYoursBlockerCount(receipt);
      if (seriesId === "weighted_zero_comment") {
        const weighted = weightedModuleRate(receipt, "zero_comment_approval_rate");
        return weighted === null ? null : weighted * 100;
      }
      if (seriesId === "llm_calls") return isSchemaV01Receipt(receipt) ? null : typeof (getReceiptLanes(receipt).safe_compliance || {}).llm_calls_made === "number" ? getReceiptLanes(receipt).safe_compliance.llm_calls_made : null;
      return null;
    });
  }

  function buildSparkline(documentRef, values) {
    const ui = createUi(documentRef);
    const sparkline = ui.svg(null, "svg", { width: 120, height: 24, viewBox: "0 0 120 24", "aria-hidden": "true", class: "sparkline" });
    const numeric = values.filter((value) => typeof value === "number" && isFinite(value));
    if (numeric.length < 2) return sparkline;
    const minimum = Math.min.apply(null, numeric);
    const maximum = Math.max.apply(null, numeric);
    const range = maximum - minimum || 1;
    const points = numeric.map((value, index) => (2 + (index * 116) / (numeric.length - 1)).toFixed(2) + "," + (21 - ((value - minimum) / range) * 18).toFixed(2));
    ui.svg(sparkline, "polyline", { points: points.join(" "), fill: "none", stroke: "#0F4C81", "stroke-width": 1.5, class: "sparkline-line" });
    return sparkline;
  }

  function renderKpiStrip(state, receipt, documentRef) {
    const ui = createUi(documentRef);
    const catalog = (state.bundle && state.bundle.crosswalk_catalog) || {};
    const strip = ui.attrs(ui.make("section", "kpi-strip"), { "aria-label": "Executive KPI cards" });
    const receipts = state.receipts || [];
    const isSchemaV01 = isSchemaV01Receipt(receipt);
    const normalized = receipt.normalized || {};
    const safeLane = (normalized.lanes || {}).safe_compliance || {};
    const yoursLane = (normalized.lanes || {}).yours_ip_hygiene || {};
    const privacyPolicy = normalized.privacy_policy || {};
    const card = (kicker, title, seriesId) => {
      const node = ui.make("article", "kpi-card");
      ui.div(node, "kpi-kicker", kicker);
      ui.h3(node, "kpi-title", title);
      return {
        finish: () => {
          if (receipts.length >= 2 && !isSchemaV01) node.appendChild(buildSparkline(documentRef, getKpiSeries(receipts, seriesId)));
          strip.appendChild(node);
        },
        line: (label, value, valueClass) => {
          const row = ui.div(node, "kpi-row");
          ui.span(row, "kpi-label", label);
          ui.span(row, "kpi-value" + (valueClass ? " " + valueClass : ""), value);
        },
        note: (text) => {
          ui.span(node, "schema-v01-badge", SCHEMA_V01_BADGE_TEXT);
          ui.p(node, "section-note", text);
        }
      };
    };
    const compliance = card("01 Safe · Compliance", "Compliance Drift", "safe_high_critical");
    if (isSchemaV01) {
      compliance.note("The Safe compliance lane is not part of schema 0.1.0.");
    } else {
      const counts = getSafeFindingCounts(receipt);
      const posture = getControlPosture(receipt, catalog);
      compliance.line("Severity", "CRITICAL " + counts.CRITICAL + " · HIGH " + counts.HIGH + " · MEDIUM " + counts.MEDIUM + " · LOW " + counts.LOW, "value-mono");
      compliance.line("Frameworks evaluated", String(posture.frameworks.length), "value-mono");
      compliance.line("Controls", posture.clean + " clean · " + posture.withFindings + " with findings", "value-mono");
    }
    compliance.finish();
    const yours = card("02 Yours · IP Hygiene", "IP & Build Hygiene", "yours_blockers");
    if (isSchemaV01) {
      yours.note("The Yours IP and license lane is not part of schema 0.1.0.");
    } else {
      const counts = getYoursFindingCounts(receipt);
      yours.line("License blockers", "COPYLEFT_DENY " + counts.COPYLEFT_DENY + " · WARN + UNKNOWN " + (counts.COPYLEFT_WARN + counts.UNKNOWN_LICENSE) + " · SOURCE_MAP " + counts.SOURCE_MAP, "value-mono");
      yours.line("Manifests / SBOM", String(yoursLane.manifests_scanned) + " manifests · SBOM " + (yoursLane.sbom_used ? "Yes" : "No"), "value-mono");
    }
    yours.finish();
    const oversight = card("03 Oversight · Depth", "Critical Code Path Oversight", "weighted_zero_comment");
    const drift = getNetDriftDelta(receipt);
    oversight.line("Zero-comment approval", formatPercent(weightedModuleRate(receipt, "zero_comment_approval_rate")), "value-mono");
    oversight.line("Fast uncommented", formatPercent(weightedModuleRate(receipt, "fast_uncommented_approval_rate")), "value-mono");
    oversight.line("Modules", getReportedModules(receipt).length + " reported · " + getSuppressedModules(receipt).length + " suppressed" + (getOversightModules(receipt).length ? "" : " · no critical code path modules"), "value-mono");
    oversight.line("Net drift", drift ? formatSignedPercent(drift.delta) + " " + drift.direction : "no drift delta", drift && drift.direction === "DEGRADING" ? "value-danger" : drift ? "value-good" : "");
    oversight.finish();
    const efficiency = card("04 Triage & Cost", "Local-Runner Efficiency & Privacy", "llm_calls");
    if (isSchemaV01) {
      efficiency.note("Triage and LLM metrics are not in schema 0.1.0.");
    } else {
      const triaged = typeof safeLane.files_triaged === "number" ? safeLane.files_triaged : 0;
      const evaluated = typeof safeLane.files_evaluated_by_llm === "number" ? safeLane.files_evaluated_by_llm : 0;
      const skipped = Math.max(0, triaged - evaluated);
      efficiency.line("Local filter", skipped + " / " + triaged + " files filtered locally (" + (triaged > 0 ? (skipped / triaged) * 100 : 0).toFixed(1) + "% zero-token skip)", "value-mono");
      efficiency.line("LLM calls / egress", String(safeLane.llm_calls_made) + " calls · " + String(privacyPolicy.llm_egress_target || "none"), "value-mono");
      efficiency.line("Source persisted", privacyPolicy.source_code_persisted ? "true" : "false", "value-mono");
    }
    efficiency.finish();
    return strip;
  }

  // Module 3: Tab 1 — Framework Crosswalk Heatmap & Code-Free Findings
  // Clause heatmap rows from the catalog plus expandable findings metadata.

  function renderFilterChips(ui, parent, label, options, isActive, onSelect) {
    const row = ui.make("div", "filter-chip-row");
    ui.span(row, "filter-label", label);
    ui.button(row, "All", "filter-chip" + (isActive(null) ? " filter-chip-active" : ""), () => onSelect(null));
    for (const option of options) {
      const active = isActive(option.id);
      ui.button(row, option.label, "filter-chip" + (active ? " filter-chip-active" : "") + (option.extraClass ? " " + option.extraClass : ""), () => onSelect(option.id), { "aria-pressed": active ? "true" : "false" });
    }
    parent.appendChild(row);
    return row;
  }
  function severityClass(severity) {
    return severity === "CRITICAL" || severity === "HIGH" ? "severity-badge severity-high" : "severity-badge severity-medium";
  }

  function renderCrosswalkTab(state, receipt, documentRef, actions) {
    const ui = createUi(documentRef);
    const panel = ui.make("section", "tab-panel crosswalk-panel");
    ui.h2(panel, "section-heading", "Framework Crosswalk & Findings");
    if (isSchemaV01Receipt(receipt)) {
      ui.span(panel, "schema-v01-badge", SCHEMA_V01_BADGE_TEXT);
      ui.p(panel, "section-note", "Schema 0.1.0 is oversight-only; Safe lane not included.");
      return panel;
    }
    const safeLane = ((receipt.normalized || {}).lanes || {}).safe_compliance || {};
    const catalog = (state.bundle && state.bundle.crosswalk_catalog) || {};
    const activeFrameworks = getActiveFrameworks(receipt);
    const findings = Array.isArray(safeLane.findings) ? safeLane.findings : [];
    const isActive = (frameworkId) => activeFrameworks.indexOf(frameworkId) >= 0;
    const toggleFramework = (frameworkId) => actions.setFrameworkFilter(state.frameworkFilter === frameworkId ? null : frameworkId);
    renderFilterChips(ui, panel, "Frameworks", FRAMEWORK_DEFINITIONS.map((framework) => ({ id: framework.id, label: framework.label, extraClass: isActive(framework.id) ? "" : "filter-chip-inactive" })), (id) => state.frameworkFilter === id, toggleFramework);
    const worstRank = (controlId, frameworkId) => {
      let worst = 0;
      for (const finding of findings) {
        const clauses = Array.isArray(finding.framework_clauses) ? finding.framework_clauses : [];
        if (finding.control_id !== controlId || !clauses.some((clause) => String(clause).indexOf(frameworkId + ":") === 0)) continue;
        const rank = finding.severity === "CRITICAL" || finding.severity === "HIGH" ? 2 : finding.severity === "MEDIUM" || finding.severity === "LOW" ? 1 : 0;
        if (rank > worst) worst = rank;
      }
      return worst;
    };
    const heatmap = ui.table(["Control family"].concat(FRAMEWORK_DEFINITIONS.map((framework) => framework.label)), "heatmap-table", "heatmap-header-cell");
    FRAMEWORK_DEFINITIONS.forEach((framework, index) => {
      if (!isActive(framework.id)) heatmap.headRow.childNodes[index + 1].className += " heatmap-cell-inactive";
    });
    const addHeatmapRow = (controlId, title, cellFor) => {
      const row = ui.tr(heatmap.body);
      const header = ui.attrs(ui.th(row, "heatmap-row-header"), { scope: "row" });
      ui.div(header, "control-id", controlId);
      ui.div(header, "control-title", title);
      for (const framework of FRAMEWORK_DEFINITIONS) {
        const spec = cellFor(framework);
        const cell = ui.td(row);
        let className = "heatmap-cell";
        let text = spec.text;
        if (!isActive(framework.id)) {
          text = "Not Active";
          className += " heatmap-cell-inactive";
        } else {
          className += spec.rank === 2 ? " heatmap-cell-high" : spec.rank === 1 ? " heatmap-cell-medium" : " heatmap-cell-pass";
        }
        if (state.frameworkFilter === framework.id) className += " heatmap-cell-filtered";
        ui.button(cell, text, className, () => toggleFramework(framework.id), { "aria-label": framework.label + " " + controlId + " " + text });
      }
    };
    for (const controlId of Object.keys(catalog)) {
      const entry = catalog[controlId] || {};
      const mapped = entry.frameworks || {};
      addHeatmapRow(controlId, entry.title || "", (framework) => {
        const citations = Array.isArray(mapped[framework.id]) ? mapped[framework.id].join(", ") : "";
        return { text: citations || "—", rank: citations ? worstRank(controlId, framework.id) : 0 };
      });
    }
    let oversightRank = 0;
    for (const moduleValue of getReportedModules(receipt)) {
      if (moduleValue.risk_flag === "HIGH_REVIEW_COMPRESSION") oversightRank = 2;
      else if (moduleValue.risk_flag === "MODERATE_REVIEW_COMPRESSION" && oversightRank < 1) oversightRank = 1;
    }
    addHeatmapRow("OVERSIGHT-REVIEW-DEPTH", "Oversight review-compression flags", (framework) => ({ text: OVERSIGHT_FRAMEWORK_CLAUSES[framework.id] || "—", rank: oversightRank }));
    ui.div(panel, "heatmap-scroller").appendChild(heatmap.node);
    const severityRow = renderFilterChips(ui, panel, "Severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((value) => ({ id: value, label: value })), (id) => state.severityFilter === id, (id) => actions.setSeverityFilter(id === null ? null : state.severityFilter === id ? null : id));
    const searchInput = ui.make("input", "search-input");
    searchInput.type = "search";
    searchInput.placeholder = "Filter findings";
    searchInput.setAttribute("aria-label", "Filter findings");
    searchInput.value = typeof state.searchQuery === "string" ? state.searchQuery : "";
    ui.on(searchInput, "change", () => actions.setSearchQuery(searchInput.value));
    severityRow.appendChild(searchInput);
    const filteredFindings = findings.filter((finding) => {
      if (state.frameworkFilter) {
        const clauses = Array.isArray(finding.framework_clauses) ? finding.framework_clauses : [];
        if (!clauses.some((clause) => String(clause).indexOf(state.frameworkFilter + ":") === 0)) return false;
      }
      if (state.severityFilter && finding.severity !== state.severityFilter) return false;
      if (state.searchQuery) {
        const searchable = [finding.control_id, finding.signal_category, finding.file_path, finding.deal_consequence_tag].join(" ").toLowerCase();
        if (searchable.indexOf(String(state.searchQuery).toLowerCase()) < 0) return false;
      }
      return true;
    });
    if (!findings.length) {
      ui.p(panel, "section-note", "No Safe findings.");
      return panel;
    }
    if (!filteredFindings.length) {
      ui.p(panel, "section-note", "No Safe findings match the current filter.");
      return panel;
    }
    const table = ui.table(["Severity", "Control ID", "Signal Category", "Framework Clauses", "Location (file_path:line_number)", "Confidence", "Consequence Tag"], "findings-table");
    for (const finding of filteredFindings) {
      const row = ui.tr(table.body, "finding-row");
      const severityCell = ui.td(row);
      ui.span(severityCell, severityClass(finding.severity), finding.severity || "");
      const toggle = ui.button(severityCell, "Details", "row-toggle-button", () => {
        const detailRow = row.nextSibling;
        if (detailRow) {
          detailRow.hidden = !detailRow.hidden;
          toggle.textContent = detailRow.hidden ? "Details" : "Hide";
          toggle.setAttribute("aria-expanded", detailRow.hidden ? "false" : "true");
        }
      }, { "aria-expanded": "false" });
      ui.cell(row, "value-mono", finding.control_id || "");
      ui.cell(row, "", finding.signal_category || "");
      const clauses = Array.isArray(finding.framework_clauses) ? finding.framework_clauses.join(", ") : "";
      ui.cell(row, "value-mono value-small", clauses);
      const locationCell = ui.td(row);
      const locationText = String(finding.file_path || "") + ":" + String(finding.line_number || "");
      ui.span(locationCell, "value-mono value-small", locationText);
      ui.button(locationCell, "Copy", "verification-copy-button", () => copyTextToClipboard(locationText, documentRef));
      ui.cell(row, "value-mono", String(finding.confidence));
      ui.cell(row, "consequence-tag", finding.deal_consequence_tag || "");
      const detailRow = ui.tr(table.body, "detail-row");
      detailRow.hidden = true;
      const detailCell = ui.td(detailRow);
      detailCell.colSpan = 7;
      const detailBlock = ui.div(detailCell, "detail-block");
      const entry = catalog[finding.control_id] || {};
      const addDetail = (term, value, mono) => {
        ui.strong(detailBlock, "", term);
        ui.span(detailBlock, mono ? "value-mono value-small" : "", value);
        ui.br(detailBlock);
      };
      addDetail("What this signal indicates: ", entry.title || "No catalog description.", false);
      const mapped = entry.frameworks || {};
      const mappedParts = Object.keys(mapped).map((frameworkId) => getFrameworkLabel(frameworkId) + " " + (mapped[frameworkId] || []).join(", "));
      addDetail("Mapped clauses: ", mappedParts.join("; ") || clauses || "—", true);
      addDetail("Typical auditor/remediation action: ", entry.auditor_context || "Attach evidence and re-run.", false);
    }
    panel.appendChild(table.node);
    return panel;
  }

  // Module 4: Tab 2 — Review-Depth Compression & Continuity Visuals
  // Horizontal SVG bars, benchmark overlays, drift pills, suppressed
  // accordion and diligence continuity panel.

  function reviewDepthModel(receipt) {
    return getReportedModules(receipt).slice().sort((left, right) => {
      const leftRank = RISK_FLAG_RANK[left.risk_flag] === undefined ? 9 : RISK_FLAG_RANK[left.risk_flag];
      const rightRank = RISK_FLAG_RANK[right.risk_flag] === undefined ? 9 : RISK_FLAG_RANK[right.risk_flag];
      return leftRank !== rightRank ? leftRank - rightRank : (right.zero_comment_approval_rate || 0) - (left.zero_comment_approval_rate || 0);
    });
  }
  function benchmarkReferenceLines(bundle) {
    if (!bundle || !bundle.show_benchmark_overlay) return [];
    const reference = bundle.benchmark_reference || {};
    const lines = [];
    if (typeof reference.weighted_zero_comment_rate === "number" && isFinite(reference.weighted_zero_comment_rate)) lines.push({ id: "weighted", rate: reference.weighted_zero_comment_rate, label: formatPercent(reference.weighted_zero_comment_rate) + " benchmark", color: "#0F4C81" });
    if (typeof reference.median_module_zero_comment_rate === "number" && isFinite(reference.median_module_zero_comment_rate)) lines.push({ id: "median", rate: reference.median_module_zero_comment_rate, label: formatPercent(reference.median_module_zero_comment_rate) + " median", color: "#4A4F55" });
    return lines;
  }
  function buildReviewDepthChart(documentRef, receipt, bundle) {
    const ui = createUi(documentRef);
    const modules = reviewDepthModel(receipt);
    const chartLeft = 220;
    const barWidth = 380;
    const rowHeight = 54;
    const chartTop = 52;
    const chartHeight = chartTop + modules.length * rowHeight + 14;
    const chart = ui.svg(null, "svg", { viewBox: "0 0 760 " + chartHeight, width: "100%", height: String(chartHeight), class: "viewer-chart review-depth-chart", role: "img", "aria-label": "Critical Code Path Review Depth by Module" });
    ui.svg(chart, "title", {}, "Critical Code Path Review Depth by Module");
    for (const tick of [{ value: 0, label: "0%" }, { value: 0.5, label: "50%" }, { value: 1, label: "100%" }]) {
      const x = chartLeft + tick.value * barWidth;
      ui.svg(chart, "line", { x1: x, y1: chartTop - 8, x2: x, y2: chartTop + modules.length * rowHeight, stroke: "#E2DFD7", "stroke-width": 1, class: "svg-grid-line" });
      ui.svg(chart, "text", { x: x, y: 16, "text-anchor": "middle", class: "svg-tick-label" }, tick.label);
    }
    const clampRate = (value) => typeof value === "number" && isFinite(value) ? Math.max(0, Math.min(1, value)) : 0;
    const rect = (y, width, height, fill, className) => ui.svg(chart, "rect", { x: chartLeft, y: y, width: width, height: height, fill: fill, class: className });
    modules.forEach((moduleValue, index) => {
      const rowY = chartTop + index * rowHeight;
      ui.svg(chart, "text", { x: 0, y: rowY + 15, class: "svg-module-label" }, moduleValue.module_path);
      rect(rowY, barWidth, 16, "#E2DFD7", "svg-bar-track");
      rect(rowY, clampRate(moduleValue.zero_comment_approval_rate) * barWidth, 16, RISK_FLAG_FILL[moduleValue.risk_flag] || "#0F4C81", "svg-primary-bar");
      rect(rowY, clampRate(moduleValue.fast_uncommented_approval_rate) * barWidth, 16, RISK_FLAG_DARK_FILL[moduleValue.risk_flag] || "#0B2E4F", "svg-fast-bar");
      rect(rowY + 22, barWidth, 5, "#E2DFD7", "svg-bar-track");
      rect(rowY + 22, clampRate(moduleValue.post_first_review_commit_ratio) * barWidth, 5, "#0F4C81", "svg-secondary-bar");
      const median = moduleValue.median_last_push_to_approval_min === null || moduleValue.median_last_push_to_approval_min === undefined ? "n/a" : String(moduleValue.median_last_push_to_approval_min);
      ui.svg(chart, "text", { x: chartLeft, y: rowY + 42, class: "svg-caption-label" }, "Zero-comment " + formatPercent(moduleValue.zero_comment_approval_rate) + " · Fast " + formatPercent(moduleValue.fast_uncommented_approval_rate) + " · Post-review commits " + formatPercent(moduleValue.post_first_review_commit_ratio) + " · Median push-to-approval " + median + " min · " + String(moduleValue.large_critical_path_pr_count) + " large PRs");
    });
    const referenceLines = benchmarkReferenceLines(bundle);
    const bottom = chartTop + modules.length * rowHeight - 4;
    referenceLines.forEach((line, index) => {
      const x = chartLeft + clampRate(line.rate) * barWidth;
      ui.svg(chart, "line", { x1: x, y1: chartTop - 8, x2: x, y2: bottom, stroke: line.color, "stroke-width": 1.5, "stroke-dasharray": "5 4", class: "benchmark-line", "data-benchmark": line.id });
      ui.svg(chart, "text", { x: x + 3, y: chartTop - 8 - (referenceLines.length - 1 - index) * 13, fill: line.color, class: "svg-benchmark-label" }, line.label);
    });
    return chart;
  }
  function renderSuppressedAccordion(documentRef, receipt) {
    const ui = createUi(documentRef);
    const modules = getSuppressedModules(receipt);
    const accordion = ui.details(null, "suppressed-accordion");
    ui.summary(accordion, "accordion-summary", "Privacy-Suppressed Modules (" + modules.length + ")");
    ui.p(accordion, "works-council-note", "Works-Council (BetrVG § 87(1)(6)): k >= 3 contributors, N >= 3 large PRs.");
    if (!modules.length) {
      ui.p(accordion, "section-note", "No privacy-suppressed modules.");
      return accordion;
    }
    const list = ui.ul(accordion, "suppressed-list");
    for (const moduleValue of modules) {
      const item = ui.li(list, "suppressed-item");
      ui.span(item, "value-mono suppressed-path", moduleValue.module_path || "");
      ui.span(item, "suppressed-meta", "Discovery basis: " + String(moduleValue.basis || ""));
      ui.span(item, "suppressed-meta", "Privacy status: " + String(moduleValue.status || ""));
    }
    return accordion;
  }
  function renderContinuityPanel(documentRef, receipt) {
    const ui = createUi(documentRef);
    const panel = ui.make("section", "continuity-panel");
    ui.h3(panel, "section-subheading", "Continuity & Bus-Factor");
    const normalized = receipt.normalized || {};
    const continuity = getOversightLane(receipt).diligence_continuity;
    if (normalized.mode === "diligence" && continuity && typeof continuity === "object" && !Array.isArray(continuity)) {
      const grid = ui.div(panel, "stat-grid");
      for (const stat of [["Single-Maintainer Critical Code Path Modules", continuity.single_maintainer_module_count], ["Unowned Critical Code Path Modules lacking CODEOWNERS", continuity.unowned_critical_path_module_count]]) {
        const card = ui.div(grid, "stat-card");
        ui.div(card, "stat-label", stat[0]);
        ui.div(card, "stat-value", String(stat[1]));
      }
      const bucketCard = ui.div(grid, "stat-card bucket-card");
      ui.div(bucketCard, "stat-label", "Modules by concentration bucket");
      const buckets = continuity.modules_by_concentration_bucket || {};
      const definitions = [{ key: "under_50_pct", label: "Under 50%" }, { key: "50_to_79_pct", label: "50–79%" }, { key: "80_pct_or_more", label: "80%+" }];
      const maximum = Math.max(1, ...definitions.map((definition) => typeof buckets[definition.key] === "number" ? buckets[definition.key] : 0));
      for (const definition of definitions) {
        const value = typeof buckets[definition.key] === "number" ? buckets[definition.key] : 0;
        const row = ui.div(bucketCard, "bucket-row");
        ui.span(row, "bucket-label", definition.label);
        ui.div(ui.div(row, "meter-track"), "meter-fill").style.width = ((value / maximum) * 100).toFixed(1) + "%";
        ui.span(row, "bucket-count value-mono", String(value));
      }
    } else if (normalized.mode === "internal") {
      const note = ui.div(panel, "internal-note-card");
      ui.p(note, "section-note", "Concentration counts are suppressed in internal Works-Council mode. Unlock with:");
      ui.code(note, "code-flag", "--mode diligence --authorize-diligence-export");
    } else {
      ui.p(panel, "section-note", "No diligence continuity metrics in this receipt.");
    }
    return panel;
  }
  function renderReviewDepthTab(state, receipt, documentRef) {
    const ui = createUi(documentRef);
    const panel = ui.make("section", "tab-panel review-depth-panel");
    ui.h2(panel, "section-heading", "Review-Depth Compression & Continuity");
    const chartBlock = ui.section(panel, "chart-block");
    ui.h3(chartBlock, "section-subheading", "Critical Code Path Review Depth by Module");
    const modules = reviewDepthModel(receipt);
    if (!modules.length) {
      ui.p(chartBlock, "section-note", "No reported critical code path modules.");
    } else {
      chartBlock.appendChild(buildReviewDepthChart(documentRef, receipt, state.bundle || {}));
      const driftPills = ui.div(chartBlock, "drift-pills");
      for (const moduleValue of modules) {
        if (!moduleValue.drift_delta || typeof moduleValue.drift_delta !== "object") continue;
        const drift = moduleValue.drift_delta;
        const direction = String(drift.direction || "STABLE");
        const arrow = direction === "DEGRADING" ? "▲" : direction === "IMPROVING" ? "▼" : "•";
        const item = ui.div(driftPills, "drift-item");
        ui.span(item, "value-mono value-small", moduleValue.module_path);
        ui.span(item, "drift-pill " + (direction === "DEGRADING" ? "drift-degrading" : direction === "IMPROVING" ? "drift-improving" : "drift-stable"), arrow + " " + formatSignedPercent(drift.zero_comment_approval_rate_delta) + " " + direction + " vs. prior 90d");
      }
      if (!driftPills.firstChild) chartBlock.removeChild(driftPills);
    }
    panel.appendChild(renderSuppressedAccordion(documentRef, receipt));
    panel.appendChild(renderContinuityPanel(documentRef, receipt));
    return panel;
  }

  // Module 5: Tab 3 — IP Chain-of-Title & Build Hygiene (Yours Lane)
  // Summary bar, rule filters, diligence context and license table.

  function renderLicenseTab(state, receipt, documentRef, actions) {
    const ui = createUi(documentRef);
    const panel = ui.make("section", "tab-panel license-panel");
    ui.h2(panel, "section-heading", "IP Chain-of-Title & Build Hygiene");
    if (isSchemaV01Receipt(receipt)) {
      ui.span(panel, "schema-v01-badge", SCHEMA_V01_BADGE_TEXT);
      ui.p(panel, "section-note", "Schema 0.1.0 is oversight-only; Yours lane not included.");
      return panel;
    }
    const yoursLane = getReceiptLanes(receipt).yours_ip_hygiene || {};
    const counts = getYoursFindingCounts(receipt) || {};
    const summary = ui.div(panel, "summary-bar");
    for (const stat of [["Manifests Scanned", String(yoursLane.manifests_scanned)], ["SBOM Input Used", yoursLane.sbom_used ? "Yes" : "No"]]) {
      const node = ui.div(summary, "summary-stat");
      ui.span(node, "kpi-label", stat[0]);
      ui.span(node, "summary-stat-value value-mono", stat[1]);
    }
    for (const key of ["COPYLEFT_DENY", "COPYLEFT_WARN", "UNKNOWN_LICENSE", "SOURCE_MAP"]) {
      ui.span(summary, key === "COPYLEFT_DENY" ? "summary-pill summary-pill-deny" : key === "SOURCE_MAP" ? "summary-pill summary-pill-high" : "summary-pill summary-pill-warn", key + ": " + (counts[key] || 0));
    }
    renderFilterChips(ui, panel, "Rules", ["COPYLEFT_DENY", "COPYLEFT_WARN", "UNKNOWN_LICENSE", "SOURCE_MAP", "EXPOSED_SOURCE_MAP_CONFIG"].map((ruleId) => ({ id: ruleId, label: ruleId })), (id) => state.licenseFilter === id, (id) => actions.setLicenseFilter(id === null ? null : state.licenseFilter === id ? null : id));
    ui.p(panel, "diligence-context", "M&A diligence context: strong copyleft (AGPL-3.0, SSPL-1.0) or production .map bundles trigger legal conditions.");
    const findings = Array.isArray(yoursLane.findings) ? yoursLane.findings : [];
    const filtered = findings.filter((finding) => {
      if (state.licenseFilter && finding.rule_id !== state.licenseFilter) return false;
      if (state.searchQuery && [finding.rule_id, finding.package_name, finding.spdx_id, finding.manifest_path].join(" ").toLowerCase().indexOf(String(state.searchQuery).toLowerCase()) < 0) return false;
      return true;
    });
    if (!findings.length) {
      ui.p(panel, "section-note", "No Yours findings.");
      return panel;
    }
    if (!filtered.length) {
      ui.p(panel, "section-note", "No Yours findings match the current filter.");
      return panel;
    }
    const table = ui.table(["Severity", "Rule ID", "Package & Version", "SPDX License", "Manifest / Config Path", "Deal Consequence Tag"], "findings-table license-table");
    for (const finding of filtered) {
      const row = ui.tr(table.body);
      ui.span(ui.td(row), severityClass(finding.severity), finding.severity || "");
      ui.cell(row, "value-mono", finding.rule_id || "");
      ui.cell(row, "value-mono", packageLabel(finding));
      ui.cell(row, "value-mono", finding.spdx_id || "n/a");
      ui.cell(row, "value-mono", finding.manifest_path || "");
      ui.cell(row, "consequence-tag", finding.deal_consequence_tag || "");
    }
    panel.appendChild(table.node);
    return panel;
  }

  // Module 6: Tab 4 — Longitudinal Timeline & "Before vs. After" Run Diff
  // Multi-run SVG trend chart plus set-difference comparison buckets.

  function getTrendSeries(state) {
    const receipts = state.receipts || [];
    return [
      { id: "safe_high_critical", label: "High/Critical Compliance Drift Count", color: "#B42318", values: receipts.map(getSafeHighCriticalCount) },
      { id: "yours_blockers", label: "Copyleft / IP Blockers", color: "#9A5B00", values: receipts.map(getYoursBlockerCount) },
      { id: "weighted_zero_comment", label: "Weighted Zero-Comment Approval Rate (%)", color: "#0F4C81", values: receipts.map((receipt) => { const rate = weightedModuleRate(receipt, "zero_comment_approval_rate"); return rate === null ? null : rate * 100; }) }
    ];
  }
  function buildTrendChart(documentRef, state, series) {
    const ui = createUi(documentRef);
    const receipts = state.receipts || [];
    const hidden = state.hiddenSeries || {};
    const left = 48;
    const top = 18;
    const plotWidth = 696;
    const plotHeight = 184;
    const chart = ui.svg(null, "svg", { viewBox: "0 0 760 240", width: "100%", height: "240", class: "viewer-chart trend-chart", role: "img", "aria-label": "Multi-Run Longitudinal Trend" });
    ui.svg(chart, "title", {}, "Multi-Run Longitudinal Trend");
    let maximum = 1;
    for (const entry of series) {
      if (!hidden[entry.id]) for (const value of entry.values) if (typeof value === "number" && isFinite(value) && value > maximum) maximum = value;
    }
    ui.svg(chart, "line", { x1: left, y1: top, x2: left, y2: top + plotHeight, stroke: "#4A4F55", "stroke-width": 1, class: "svg-axis-line" });
    ui.svg(chart, "line", { x1: left, y1: top + plotHeight, x2: left + plotWidth, y2: top + plotHeight, stroke: "#4A4F55", "stroke-width": 1, class: "svg-axis-line" });
    for (let tick = 0; tick <= 2; tick++) {
      const tickY = top + plotHeight - (tick / 2) * plotHeight;
      ui.svg(chart, "text", { x: left - 6, y: tickY + 4, "text-anchor": "end", class: "svg-tick-label" }, String(Math.round((maximum * tick) / 2 * 10) / 10));
      if (tick > 0) ui.svg(chart, "line", { x1: left, y1: tickY, x2: left + plotWidth, y2: tickY, stroke: "#E2DFD7", "stroke-width": 1, class: "svg-grid-line" });
    }
    const xPosition = (index) => receipts.length <= 1 ? left + plotWidth / 2 : left + (index * plotWidth) / (receipts.length - 1);
    receipts.forEach((receipt, index) => {
      ui.svg(chart, "text", { x: xPosition(index), y: 228, "text-anchor": "middle", class: "svg-tick-label" }, formatDateStamp((receipt.normalized || {}).generated_at_utc));
    });
    for (const entry of series) {
      if (hidden[entry.id]) continue;
      const points = [];
      entry.values.forEach((value, index) => {
        if (typeof value === "number" && isFinite(value)) points.push({ x: xPosition(index), y: top + plotHeight - (value / maximum) * plotHeight, value: value });
      });
      if (!points.length) continue;
      ui.svg(chart, "polyline", { points: points.map((point) => point.x.toFixed(2) + "," + point.y.toFixed(2)).join(" "), fill: "none", stroke: entry.color, "stroke-width": 2, class: "trend-line", "data-series": entry.id });
      for (const point of points) {
        const circle = ui.svg(chart, "circle", { cx: point.x, cy: point.y, r: 3, fill: entry.color, class: "trend-point", "data-series": entry.id });
        ui.svg(circle, "title", {}, entry.label + ": " + (entry.id === "weighted_zero_comment" ? point.value.toFixed(1) + "%" : String(point.value)));
      }
    }
    return chart;
  }
  function collectRunDiffItems(receipt) {
    const items = [];
    const lanes = getReceiptLanes(receipt);
    const safe = lanes.safe_compliance;
    if (safe && safe.status !== NOT_IN_SCHEMA_V01 && Array.isArray(safe.findings)) {
      for (const finding of safe.findings) {
        if (finding && typeof finding.finding_id === "string") items.push({ lane: "safe", key: finding.finding_id, label: String(finding.control_id || "") + " · " + String(finding.signal_category || "") + " · " + String(finding.file_path || "") + ":" + String(finding.line_number || ""), detail: String(finding.severity || "") + " · " + String(finding.deal_consequence_tag || "") });
      }
    }
    const yours = lanes.yours_ip_hygiene;
    if (yours && yours.status !== NOT_IN_SCHEMA_V01 && Array.isArray(yours.findings)) {
      for (const finding of yours.findings) {
        if (finding) items.push({ lane: "yours", key: [String(finding.rule_id || ""), String(finding.manifest_path || ""), String(finding.package_name || "")].join("|"), label: String(finding.rule_id || "") + " · " + (finding.package_name ? String(finding.package_name) : "n/a") + " · " + String(finding.manifest_path || ""), detail: String(finding.severity || "") + " · " + String(finding.spdx_id || "n/a") });
      }
    }
    const oversight = lanes.oversight;
    if (oversight && Array.isArray(oversight.critical_path_modules)) {
      for (const moduleValue of oversight.critical_path_modules) {
        if (moduleValue && moduleValue.status === "REPORTED" && typeof moduleValue.module_path === "string") items.push({ lane: "oversight", key: [moduleValue.module_path, String(moduleValue.risk_flag || "")].join("|"), label: moduleValue.module_path + " · " + String(moduleValue.risk_flag || ""), detail: "Basis: " + String(moduleValue.basis || "") });
      }
    }
    return items;
  }
  function computeRunDiff(receiptA, receiptB) {
    const mapA = {};
    const mapB = {};
    const orderA = [];
    const orderB = [];
    const collect = (items, map, order) => {
      for (const item of items) {
        const key = item.lane + ":" + item.key;
        if (!map[key]) {
          map[key] = item;
          order.push(key);
        }
      }
    };
    collect(collectRunDiffItems(receiptA), mapA, orderA);
    collect(collectRunDiffItems(receiptB), mapB, orderB);
    const result = { resolved: [], "new": [], persisting: [] };
    for (const key of orderA) (mapB[key] ? result.persisting : result.resolved).push(mapB[key] ? mapB[key] : mapA[key]);
    for (const key of orderB) if (!mapA[key]) result["new"].push(mapB[key]);
    return result;
  }
  function renderDiffBucket(ui, heading, className, items) {
    const bucket = ui.make("section", "diff-bucket " + className);
    ui.h4(bucket, "diff-heading", heading);
    if (!items.length) {
      ui.p(bucket, "section-note", "None.");
      return bucket;
    }
    const list = ui.ul(bucket, "diff-list");
    for (const item of items) {
      const row = ui.li(list, "diff-item");
      ui.span(row, "lane-pill", LANE_LABELS[item.lane] || item.lane);
      ui.span(row, "diff-label", item.label);
      if (item.detail) ui.span(row, "diff-detail value-muted", item.detail);
    }
    return bucket;
  }
  function renderRunSelector(ui, parent, labelText, receipts, currentIndex, onSelect) {
    const select = ui.select(ui.label(parent, "run-selector-label", labelText), "run-selector");
    receipts.forEach((receipt, index) => ui.option(select, index, String(receipt.source_filename || "receipt") + " · " + String((receipt.normalized || {}).generated_at_utc || "")));
    select.value = String(currentIndex);
    ui.on(select, "change", () => onSelect(Number(select.value)));
    return select;
  }
  function renderTimelineTab(state, receipt, documentRef, actions) {
    const ui = createUi(documentRef);
    const panel = ui.make("section", "tab-panel timeline-panel");
    ui.h2(panel, "section-heading", "Longitudinal Timeline & Run Diff");
    const receipts = state.receipts || [];
    const series = getTrendSeries(state);
    const hidden = state.hiddenSeries || {};
    const legend = ui.div(panel, "series-legend");
    for (const entry of series) {
      const off = !!hidden[entry.id];
      ui.button(legend, entry.label, "series-toggle" + (off ? " series-toggle-off" : " series-toggle-active"), () => actions.toggleSeries(entry.id), { "aria-pressed": off ? "false" : "true" });
    }
    const chartBlock = ui.section(panel, "chart-block");
    if (receipts.length >= 2) chartBlock.appendChild(buildTrendChart(documentRef, state, series));
    else ui.p(chartBlock, "section-note", "Load two or more receipts for the trend chart.");
    const diffSection = ui.section(panel, "diff-section");
    ui.h3(diffSection, "section-subheading", "Run-to-Run Diff Comparator");
    if (receipts.length < 2) {
      ui.p(diffSection, "section-note", "Load a second receipt to compare runs.");
      return panel;
    }
    const clampIndex = (value) => Math.max(0, Math.min(typeof value === "number" ? value : 0, receipts.length - 1));
    const baseIndex = clampIndex(state.compareBaseIndex);
    const targetIndex = clampIndex(typeof state.compareTargetIndex === "number" ? state.compareTargetIndex : receipts.length - 1);
    const selectorRow = ui.div(diffSection, "run-selector-row");
    renderRunSelector(ui, selectorRow, "Baseline Run A", receipts, baseIndex, (value) => actions.setCompareBase(value));
    renderRunSelector(ui, selectorRow, "Target Run B", receipts, targetIndex, (value) => actions.setCompareTarget(value));
    const runDiff = computeRunDiff(receipts[baseIndex], receipts[targetIndex]);
    const buckets = ui.div(diffSection, "diff-buckets");
    buckets.appendChild(renderDiffBucket(ui, "Resolved Since Run A", "diff-resolved", runDiff.resolved));
    buckets.appendChild(renderDiffBucket(ui, "Newly Introduced in Run B", "diff-new", runDiff["new"]));
    buckets.appendChild(renderDiffBucket(ui, "Persisting Unresolved", "diff-persisting", runDiff.persisting));
    return panel;
  }

  // Module 7: Tab 5 — Cryptographic Receipt & Offline Exports
  // Verification checklist, metadata, canonical JSON and export buttons.

  function formatCanonicalJson(rawJsonText) {
    if (typeof rawJsonText !== "string") return "";
    try {
      return JSON.stringify(JSON.parse(rawJsonText), null, 2);
    } catch (error) {
      return rawJsonText;
    }
  }
  function renderReceiptTab(state, receipt, documentRef, actions) {
    const ui = createUi(documentRef);
    const panel = ui.make("section", "tab-panel receipt-panel");
    ui.h2(panel, "section-heading", "Cryptographic Receipt & Verifier");
    const normalized = receipt.normalized || {};
    const oversight = getOversightLane(receipt);
    ui.h3(panel, "section-subheading", "Live Verification Checklist");
    const checklist = ui.ul(panel, "checklist");
    for (const gate of VERIFICATION_GATES) {
      const item = ui.li(checklist, "checklist-item checklist-pass");
      ui.span(item, "check-mark", "✓");
      ui.span(item, "check-text", gate);
      ui.span(item, "check-status value-mono", "PASS");
    }
    const metaGrid = ui.div(panel, "meta-grid");
    for (const meta of [
      ["Policy SHA-256", normalized.policy_sha256 || "not in schema 0.1.0"],
      ["Scanner version", normalized.scanner_version || "not in schema 0.1.0"],
      ["VCS provider", normalized.vcs_provider || "not in schema 0.1.0"],
      ["Window days", oversight.window_days === undefined || oversight.window_days === null ? "not in schema 0.1.0" : String(oversight.window_days)],
      ["Mode", String(normalized.mode || "internal")],
      ["Receipt SHA-256", receipt.sha256 || ""],
      ["Generated at (UTC)", normalized.generated_at_utc || ""]
    ]) {
      const item = ui.div(metaGrid, "meta-item");
      ui.div(item, "meta-label", meta[0]);
      ui.div(item, "meta-value value-mono", meta[1]);
    }
    const details = ui.details(panel, "json-details");
    ui.summary(details, "accordion-summary", "Raw canonical JSON");
    ui.pre(details, "json-preview value-mono", formatCanonicalJson(receipt.canonical_json));
    const exportRow = ui.div(panel, "header-actions export-row");
    ui.button(exportRow, "Download Verified JSON", "action-button", () => actions.downloadVerified(receipt));
    ui.button(exportRow, "Export CSV", "action-button", () => actions.exportCsv());
    ui.button(exportRow, "Print Auditor PDF", "action-button", () => actions.printReport());
    return panel;
  }

  // Print dossier: formal cover plus all three lanes on sequential pages.

  function renderPrintDossier(state, receipt, documentRef, actions) {
    const ui = createUi(documentRef);
    const bundle = state.bundle || {};
    const normalized = receipt.normalized || {};
    const dossier = ui.make("div", "print-dossier");
    const cover = ui.section(dossier, "print-page print-cover");
    if ((bundle.is_demo) || (state.receipts || []).some((entry) => entry && entry.is_demo)) ui.div(cover, "print-ribbon", DEMO_RIBBON_TEXT);
    ui.h1(cover, "print-title", typeof bundle.report_title === "string" && bundle.report_title ? bundle.report_title : "FirmSafe Verification & Governance Report");
    const coverMeta = ui.dl(cover, "print-meta");
    const policy = normalized.privacy_policy || {};
    for (const row of [
      ["Report Title", bundle.report_title || ""],
      ["UTC Timestamp", String(normalized.generated_at_utc || "") + " (rendered " + String(bundle.rendered_at_utc || "") + ")"],
      ["Full SHA-256 Receipt String", receipt.sha256 || ""],
      ["Mode", String(normalized.mode || "internal")],
      ["Active Frameworks", getActiveFrameworks(receipt).length ? getActiveFrameworks(receipt).map(getFrameworkLabel).join(", ") : "None recorded"],
      ["Privacy Floors", "k >= " + String(policy.min_contributors_k) + " contributors · N >= " + String(policy.min_large_prs_n) + " large critical code path PRs"]
    ]) {
      ui.dt(coverMeta, "print-meta-term", row[0]);
      ui.dd(coverMeta, "print-meta-value", row[1]);
    }
    ui.p(cover, "print-disclaimer", "FirmSafe is a governance tool, not a CPA firm; not an audit or legal opinion.");
    for (const lane of [["01 Safe · Compliance", renderCrosswalkTab(state, receipt, documentRef, actions)], ["02 Yours · IP Hygiene", renderLicenseTab(state, receipt, documentRef, actions)], ["03 Oversight · Review Depth", renderReviewDepthTab(state, receipt, documentRef)]]) {
      const page = ui.section(dossier, "print-page");
      ui.h2(page, "print-lane-title", lane[0]);
      page.appendChild(lane[1]);
    }
    return dossier;
  }

  // Layout composition: header, error banner, persona bar, KPIs, tabs and
  // the print dossier. Module 1 to 7 elements are all mounted here.

  function renderPersonaPanel(state, receipt, documentRef, actions) {
    const ui = createUi(documentRef);
    const persona = state.activePersona || "executive";
    const panel = ui.make("section", "persona-panel");
    const normalized = receipt.normalized || {};
    const lanes = normalized.lanes || {};
    const safeLane = lanes.safe_compliance || {};
    const yoursLane = lanes.yours_ip_hygiene || {};
    const catalog = (state.bundle && state.bundle.crosswalk_catalog) || {};
    const isSchemaV01 = isSchemaV01Receipt(receipt);
    const safeFindings = !isSchemaV01 && Array.isArray(safeLane.findings) ? safeLane.findings : [];
    const yoursFindings = !isSchemaV01 && Array.isArray(yoursLane.findings) ? yoursLane.findings : [];
    const reportedModules = getReportedModules(receipt);
    const heading = (text) => ui.h3(panel, "persona-subtitle", text);
    const paragraph = (text, className) => ui.p(panel, className || "summary-text", text);
    const badge = () => ui.span(panel, "schema-v01-badge", SCHEMA_V01_BADGE_TEXT);
    const dealTags = (parent, findings) => {
      const tags = [];
      for (const finding of findings) {
        const tag = finding && finding.deal_consequence_tag;
        if (typeof tag === "string" && tag && tags.indexOf(tag) < 0) tags.push(tag);
      }
      if (!tags.length) {
        ui.p(parent, "section-note", "No deal tags in this lane.");
        return;
      }
      const row = ui.div(parent, "tag-row");
      for (const tag of tags) ui.span(row, "consequence-tag", tag);
    };
    if (persona === "auditor") {
      heading("Auditor Crosswalk");
      if (isSchemaV01) {
        badge();
        paragraph("The compliance crosswalk is not in schema 0.1.0.", "section-note");
      } else {
        const posture = getControlPosture(receipt, catalog);
        paragraph("Control pass/drift: " + posture.clean + " clean · " + posture.withFindings + " with findings across " + posture.frameworks.length + " frameworks.");
      }
      heading("Review-Depth Change-Management Evidence");
      const compressed = reportedModules.filter((moduleValue) => moduleValue.risk_flag === "HIGH_REVIEW_COMPRESSION").length;
      paragraph("SOC 2 CC8.1 · ISO 27001 A.8.32 · EU AI Act Art. 14 mapped to " + reportedModules.length + " modules; " + compressed + " high compression; weighted zero-comment " + formatPercent(weightedModuleRate(receipt, "zero_comment_approval_rate")) + ".");
      heading("Print-Ready Export Controls");
      paragraph("Print Auditor PDF expands all lanes onto A4 pages with cover, digest and disclaimer.");
      ui.button(panel, "Print Auditor PDF", "action-button", () => actions.printReport());
    } else if (persona === "engineering") {
      heading("Engineering Review");
      if (isSchemaV01) {
        badge();
        paragraph("Deterministic triage efficiency is not in schema 0.1.0.", "section-note");
      } else {
        const triaged = typeof safeLane.files_triaged === "number" ? safeLane.files_triaged : 0;
        const evaluated = typeof safeLane.files_evaluated_by_llm === "number" ? safeLane.files_evaluated_by_llm : 0;
        const skipped = Math.max(0, triaged - evaluated);
        paragraph("Deterministic triage efficiency: " + skipped + "/" + triaged + " local (" + (triaged > 0 ? (skipped / triaged) * 100 : 0).toFixed(1) + "% skip); LLM calls " + String(safeLane.llm_calls_made) + ".");
      }
      heading("Exact File Coordinates");
      if (!safeFindings.length) {
        paragraph("No file coordinates in this receipt.", "section-note");
      } else {
        const list = ui.div(panel, "coordinate-list");
        for (const finding of safeFindings) {
          const coordinate = String(finding.file_path || "") + ":" + String(finding.line_number || "");
          const row = ui.div(list, "coordinate-row");
          ui.span(row, "value-mono", coordinate);
          ui.button(row, "Copy", "verification-copy-button", () => copyTextToClipboard(coordinate, documentRef));
        }
      }
      heading("COGNITIVE.md Policy Coverage");
      const cognitive = reportedModules.filter((moduleValue) => moduleValue.basis === "COGNITIVE_MD").length;
      paragraph("Policy mode: " + String(normalized.policy_mode || "—") + " · COGNITIVE_MD modules: " + cognitive + " of " + reportedModules.length + ".");
    } else if (persona === "diligence") {
      heading("Deal Diligence · Safe · Yours · Runs Without You");
      for (const group of [{ title: "Safe · Compliance", findings: safeFindings }, { title: "Yours · IP Hygiene", findings: yoursFindings }]) {
        const block = ui.div(panel, "diligence-group");
        ui.h4(block, "diligence-title", group.title);
        if (isSchemaV01) ui.span(block, "schema-v01-badge", SCHEMA_V01_BADGE_TEXT);
        else dealTags(block, group.findings);
      }
      const runs = ui.div(panel, "diligence-group");
      ui.h4(runs, "diligence-title", "Runs Without You");
      const continuity = getOversightLane(receipt).diligence_continuity;
      if (normalized.mode === "diligence" && continuity && typeof continuity === "object") {
        ui.p(runs, "summary-text", "Single-maintainer critical code path modules: " + continuity.single_maintainer_module_count + " · Unowned critical code path modules lacking CODEOWNERS: " + continuity.unowned_critical_path_module_count + ".");
      } else {
        ui.p(runs, "section-note", "Individual and small-team concentration counts are suppressed in internal Works-Council mode. Unlock with CLI flag:");
        ui.code(runs, "code-flag", "--mode diligence --authorize-diligence-export");
      }
    } else {
      heading("Executive Overview");
      if (isSchemaV01) {
        badge();
        paragraph("Crosswalk posture is not in schema 0.1.0.", "section-note");
      } else {
        const posture = getControlPosture(receipt, catalog);
        paragraph("Crosswalk posture: " + posture.clean + " clean · " + posture.withFindings + " with findings across " + posture.frameworks.length + " frameworks (" + posture.frameworks.map(getFrameworkLabel).join(", ") + ").");
      }
      heading("Top High/Critical Blockers");
      const blockers = [];
      for (const finding of safeFindings) {
        if (finding.severity === "CRITICAL" || finding.severity === "HIGH") blockers.push({ severity: finding.severity, text: "Safe · " + finding.control_id + " · " + finding.signal_category + " · " + finding.deal_consequence_tag });
      }
      for (const finding of yoursFindings) {
        if (finding.severity === "CRITICAL" || finding.severity === "HIGH") blockers.push({ severity: finding.severity, text: "Yours · " + finding.rule_id + " · " + (finding.package_name || finding.manifest_path) + " · " + finding.deal_consequence_tag });
      }
      blockers.sort((left, right) => left.severity === right.severity ? 0 : left.severity === "CRITICAL" ? -1 : 1);
      if (!blockers.length) {
        paragraph("No High or Critical blockers.", "section-note");
      } else {
        const list = ui.ul(panel, "plain-list");
        for (const blocker of blockers) ui.li(list, "list-item", blocker.text);
      }
      heading("Longitudinal Trend Strip");
      const receipts = state.receipts || [];
      if (receipts.length >= 2) paragraph("Weighted zero-comment approval: " + formatPercent(weightedModuleRate(receipts[0], "zero_comment_approval_rate")) + " → " + formatPercent(weightedModuleRate(receipts[receipts.length - 1], "zero_comment_approval_rate")) + " across " + receipts.length + " runs.");
      else paragraph("Load multiple receipts for the trend.", "section-note");
    }
    return panel;
  }

  function renderTabBar(state, receipt, documentRef, actions) {
    const ui = createUi(documentRef);
    const tabBar = ui.attrs(ui.make("nav", "tab-bar"), { role: "tablist" });
    const activeTab = state.activeTab || "crosswalk";
    const isSchemaV01 = isSchemaV01Receipt(receipt);
    const lanes = getReceiptLanes(receipt);
    const counts = {
      crosswalk: isSchemaV01 ? null : ((lanes.safe_compliance || {}).findings || []).length,
      review: getReportedModules(receipt).length,
      licenses: isSchemaV01 ? null : ((lanes.yours_ip_hygiene || {}).findings || []).length,
      timeline: (state.receipts || []).length + " runs"
    };
    for (const definition of TAB_DEFINITIONS) {
      const suffix = counts[definition.id] === null || counts[definition.id] === undefined ? "" : " (" + counts[definition.id] + ")";
      const active = activeTab === definition.id;
      ui.button(tabBar, definition.label + suffix, "tab-button" + (active ? " tab-button-active" : ""), () => actions.selectTab(definition.id), { role: "tab", "aria-selected": active ? "true" : "false" });
    }
    return tabBar;
  }

  function renderViewer(state, actions, documentRef) {
    const ui = createUi(documentRef);
    const root = ui.make("div", "viewer-container viewer-layout");
    const screen = ui.div(root, "viewer-screen");
    screen.appendChild(renderHeader(state, documentRef, actions));
    const errorBanner = renderErrorBanner(state, documentRef);
    if (errorBanner) screen.appendChild(errorBanner);
    if (!(state.receipts || []).length) {
      screen.appendChild(renderEmptyState(state, documentRef, actions));
      return root;
    }
    const receipt = getSelectedReceipt(state);
    screen.appendChild(renderPersonaBar(state, documentRef, actions));
    screen.appendChild(renderPersonaPanel(state, receipt, documentRef, actions));
    screen.appendChild(renderKpiStrip(state, receipt, documentRef));
    screen.appendChild(renderTabBar(state, receipt, documentRef, actions));
    const activeTab = state.activeTab || "crosswalk";
    const tabs = {
      review: () => renderReviewDepthTab(state, receipt, documentRef),
      licenses: () => renderLicenseTab(state, receipt, documentRef, actions),
      timeline: () => renderTimelineTab(state, receipt, documentRef, actions),
      receipt: () => renderReceiptTab(state, receipt, documentRef, actions),
      crosswalk: () => renderCrosswalkTab(state, receipt, documentRef, actions)
    };
    screen.appendChild((tabs[activeTab] || tabs.crosswalk)());
    root.appendChild(renderPrintDossier(state, receipt, documentRef, actions));
    return root;
  }
  function renderErrorBanner(state, documentRef) {
    if (!state.errors || !state.errors.length) return null;
    const ui = createUi(documentRef);
    const banner = ui.attrs(ui.make("div", "error-banner"), { role: "alert" });
    for (const error of state.errors) {
      const line = ui.div(banner, "error-line");
      ui.span(line, "error-message", "[FIRMSAFE-VERIFY-FAIL] code=" + error.code + " path=" + error.path);
      if (error.filename) ui.span(line, "error-filename", " " + error.filename);
    }
    return banner;
  }
  function renderDropzone(state, documentRef, actions) {
    const ui = createUi(documentRef);
    const section = ui.make("section", "dropzone-section");
    const zone = ui.div(section, "dropzone");
    ui.p(zone, "dropzone-hint", "Drop one or more .json receipts here, or choose files.");
    const fileInput = ui.make("input", "file-input");
    fileInput.type = "file";
    fileInput.accept = ".json,application/json";
    fileInput.multiple = true;
    ui.on(fileInput, "change", () => {
      const files = Array.from(fileInput.files || []);
      fileInput.value = "";
      actions.handleFiles(files);
    });
    zone.appendChild(fileInput);
    actions.setFileInput(fileInput);
    const prevent = (event) => {
      if (event && typeof event.preventDefault === "function") event.preventDefault();
    };
    const dragOver = (event) => {
      prevent(event);
      if (event && event.dataTransfer) event.dataTransfer.dropEffect = "copy";
      zone.classList.add("dropzone-dragging");
    };
    ui.on(zone, "dragenter", dragOver);
    ui.on(zone, "dragover", dragOver);
    ui.on(zone, "dragleave", (event) => {
      prevent(event);
      zone.classList.remove("dropzone-dragging");
    });
    ui.on(zone, "drop", (event) => {
      prevent(event);
      zone.classList.remove("dropzone-dragging");
      const transfer = event && event.dataTransfer ? event.dataTransfer : null;
      actions.handleFiles(transfer && transfer.files ? Array.from(transfer.files) : []);
    });
    return section;
  }
  function renderEmptyState(state, documentRef, actions) {
    const ui = createUi(documentRef);
    const section = ui.make("section", "empty-state");
    ui.h2(section, "section-heading", "No receipts loaded");
    ui.p(section, "section-note", "Drop verified JSON receipts here.");
    section.appendChild(renderDropzone(state, documentRef, actions));
    ui.button(section, "Load Synthetic Demo", "action-button action-button-primary", () => actions.loadDemo());
    return section;
  }

  function packageLabel(finding) {
    return finding.package_name ? String(finding.package_name) + (finding.package_version ? "@" + String(finding.package_version) : "") : "n/a";
  }

  // --- 6. exporters --------------------------------------------------------
  // RFC 4180 CSV with spreadsheet formula-injection protection, plus the
  // browser print trigger.

  const CSV_COLUMNS = ["timestamp_utc", "receipt_sha256", "lane", "severity", "control_or_rule_id", "framework_clauses", "module_or_manifest", "file_path", "line_number", "metric_summary", "deal_consequence_tag"];
  function escapeCsvCell(value) {
    let text = value === null || value === undefined ? "" : String(value);
    if (/^[ \t]*[=+\-@]/.test(text)) text = "'" + text;
    if (/[",\r\n]/.test(text)) text = '"' + text.replace(/"/g, '""') + '"';
    return text;
  }
  function csvFromRows(rows) {
    return Array.isArray(rows) && rows.length ? rows.map((row) => (Array.isArray(row) ? row : []).map(escapeCsvCell).join(",")).join("\r\n") + "\r\n" : "";
  }
  function oversightMetricSummary(moduleValue) {
    const parts = [];
    for (const field of ["zero_comment_approval_rate", "fast_uncommented_approval_rate", "median_last_push_to_approval_min", "post_first_review_commit_ratio", "risk_flag", "concentration_risk"]) {
      const value = moduleValue[field];
      if (value === undefined || (field === "concentration_risk" && value === null)) continue;
      parts.push(field + "=" + (field === "median_last_push_to_approval_min" && value === null ? "null" : String(value)));
    }
    if (moduleValue.drift_delta && typeof moduleValue.drift_delta === "object") {
      if (typeof moduleValue.drift_delta.direction === "string") parts.push("drift_direction=" + moduleValue.drift_delta.direction);
      if (typeof moduleValue.drift_delta.zero_comment_approval_rate_delta === "number") parts.push("drift_zero_comment_approval_rate_delta=" + moduleValue.drift_delta.zero_comment_approval_rate_delta);
    }
    return parts.join("; ");
  }
  function buildCsvRows(source) {
    const receipts = Array.isArray(source) ? source : source && Array.isArray(source.receipts) ? source.receipts : [];
    const rows = [CSV_COLUMNS.slice()];
    for (const receipt of receipts) {
      if (!receipt || typeof receipt !== "object") continue;
      const normalized = receipt.normalized || {};
      const timestamp = typeof normalized.generated_at_utc === "string" ? normalized.generated_at_utc : "";
      const sha256 = typeof receipt.sha256 === "string" ? receipt.sha256 : "";
      const lanes = normalized.lanes || {};
      const safe = lanes.safe_compliance;
      if (safe && Array.isArray(safe.findings)) for (const finding of safe.findings) rows.push([timestamp, sha256, "safe", finding.severity, finding.control_id, Array.isArray(finding.framework_clauses) ? finding.framework_clauses.join("; ") : "", finding.module_path, finding.file_path, finding.line_number, "confidence=" + finding.confidence, finding.deal_consequence_tag]);
      const yours = lanes.yours_ip_hygiene;
      if (yours && Array.isArray(yours.findings)) for (const finding of yours.findings) {
        const parts = [];
        if (finding.package_name) parts.push("package=" + packageLabel(finding));
        if (finding.spdx_id) parts.push("spdx=" + finding.spdx_id);
        rows.push([timestamp, sha256, "yours", finding.severity, finding.rule_id, "", finding.manifest_path, "", "", parts.join("; "), finding.deal_consequence_tag]);
      }
      const oversight = lanes.oversight;
      if (oversight && Array.isArray(oversight.critical_path_modules)) for (const moduleValue of oversight.critical_path_modules) {
        if (moduleValue && typeof moduleValue === "object") rows.push(moduleValue.status === "REPORTED" ? [timestamp, sha256, "oversight", moduleValue.risk_flag, "OVERSIGHT_REVIEW_DEPTH", "", moduleValue.module_path, "", "", oversightMetricSummary(moduleValue), ""] : [timestamp, sha256, "oversight", moduleValue.status, "SUPPRESSED", "", moduleValue.module_path, "", "", "", ""]);
      }
    }
    return rows;
  }
  function buildCsv(source) {
    return csvFromRows(buildCsvRows(source));
  }
  function triggerPrint(windowRef) {
    const target = windowRef || (typeof window !== "undefined" ? window : null);
    if (target && typeof target.print === "function") target.print();
  }
  const exporters = { CSV_COLUMNS: CSV_COLUMNS, escapeCsvCell: escapeCsvCell, csvFromRows: csvFromRows, buildCsvRows: buildCsvRows, buildCsv: buildCsv, triggerPrint: triggerPrint };

  // --- 7. dropzoneController and boot --------------------------------------
  // File selection and drag-and-drop read files only after checking their
  // declared size, verify raw bytes before rendering, and load the embedded
  // synthetic demo set when the page has no receipts.

  async function processFilesForStore(store, files) {
    const fileList = Array.from(files || []);
    if (!fileList.length) return;
    const added = [];
    const errors = [];
    for (const file of fileList) {
      const filename = file && typeof file.name === "string" && file.name ? file.name : "receipt.json";
      try {
        if (!file || typeof file.arrayBuffer !== "function") throw new ViewerRuntimeError("LOAD_UNREADABLE", "$", "receipt file could not be read");
        if (typeof file.size === "number" && file.size > MAX_RECEIPT_BYTES) throw new ViewerRuntimeError("LOAD_FILE_TOO_LARGE", "$", "receipt file exceeds the 16 MiB size limit");
        added.push(await buildReceiptFromBytes(filename, new Uint8Array(await file.arrayBuffer())));
      } catch (error) {
        errors.push(normalizeError(error, filename));
      }
    }
    store.setErrors(errors, "files");
    if (added.length) store.addReceipts(added, "files");
  }
  const dropzoneController = { processFilesForStore: processFilesForStore, handleFiles: processFilesForStore };
  function downloadFile(documentRef, filename, content, mimeType) {
    if (!documentRef || typeof documentRef.createElement !== "function" || typeof URL === "undefined") return false;
    const blob = new Blob([content], { type: mimeType });
    const createBlobHref = URL.createObjectURL.bind(URL);
    const releaseBlobHref = URL.revokeObjectURL.bind(URL);
    const blobHref = createBlobHref(blob);
    const link = documentRef.createElement("a");
    link.href = blobHref;
    link.download = filename;
    documentRef.body.appendChild(link);
    link.click();
    documentRef.body.removeChild(link);
    setTimeout(() => releaseBlobHref(blobHref), 0);
    return true;
  }
  async function boot() {
    if (typeof document === "undefined") return;
    const rootElement = document.getElementById("firmsafe-root");
    if (!rootElement) return;
    let bundle = { receipts: [] };
    const bootErrors = [];
    const bundleElement = document.getElementById("firmsafe-bundle");
    if (bundleElement && typeof bundleElement.textContent === "string") {
      try {
        bundle = JSON.parse(bundleElement.textContent);
      } catch (error) {
        bundle = { receipts: [] };
        bootErrors.push({ code: "LOAD_BUNDLE_PARSE", rule: "LOAD_BUNDLE_PARSE", path: "$", filename: "" });
      }
    }
    if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) bundle = { receipts: [] };
    const store = createStateStore(bundle, []);
    if (typeof window !== "undefined") window.addEventListener("securitypolicyviolation", () => store.addCspViolation("csp"));
    const prepared = await prepareEmbeddedReceipts(Array.isArray(bundle.receipts) ? bundle.receipts : [], {});
    store.setReceipts(prepared.receipts, "boot");
    store.setErrors(bootErrors.concat(prepared.errors), "boot");
    let currentFileInput = null;
    const setter = (key, reason) => (value) => {
      const patch = {};
      patch[key] = value;
      store.set(patch, reason);
    };
    const actions = {
      hasDemo: () => getDemoReceiptsFromBundle(store.getState().bundle).length > 0,
      setFileInput: (fileInput) => {
        currentFileInput = fileInput;
      },
      openFilePicker: () => {
        if (currentFileInput) currentFileInput.click();
      },
      selectReceipt: setter("selectedIndex", "select"),
      selectPersona: (personaId) => {
        const preset = PERSONA_PRESETS.find((entry) => entry.id === personaId);
        store.set({ activePersona: personaId, activeTab: preset ? preset.tab : store.getState().activeTab }, "persona");
      },
      selectTab: setter("activeTab", "tab"),
      setFrameworkFilter: setter("frameworkFilter", "framework-filter"),
      setSeverityFilter: setter("severityFilter", "severity-filter"),
      setLicenseFilter: setter("licenseFilter", "license-filter"),
      setSearchQuery: setter("searchQuery", "search"),
      toggleSeries: (seriesId) => {
        const next = Object.assign({}, store.getState().hiddenSeries || {});
        if (next[seriesId]) delete next[seriesId];
        else next[seriesId] = true;
        store.set({ hiddenSeries: next }, "series");
      },
      setCompareBase: setter("compareBaseIndex", "compare"),
      setCompareTarget: setter("compareTargetIndex", "compare"),
      downloadVerified: (receipt) => downloadFile(document, "firmsafe-verified-receipt.json", receipt && typeof receipt.canonical_json === "string" ? receipt.canonical_json : "", "application/json;charset=utf-8"),
      handleFiles: (files) => processFilesForStore(store, files),
      loadDemo: async () => {
        const state = store.getState();
        const demoReceipts = getDemoReceiptsFromBundle(state.bundle);
        if (!demoReceipts.length) {
          store.setErrors([{ code: "LOAD_NO_DEMO", rule: "LOAD_NO_DEMO", path: "$", filename: "" }], "demo");
          return;
        }
        const demoPreset = getDemoPresetFromBundle(state.bundle) || "fintech";
        const preparedDemo = await prepareEmbeddedReceipts(demoReceipts, { isDemo: true, demoPreset: demoPreset });
        store.setErrors(preparedDemo.errors, "demo");
        if (preparedDemo.receipts.length) {
          store.set({ bundle: Object.assign({}, state.bundle, { is_demo: true, demo_preset: demoPreset }) }, "demo");
          store.addReceipts(preparedDemo.receipts, "demo");
        }
      },
      exportCsv: () => {
        const state = store.getState();
        const stamp = state.bundle && typeof state.bundle.rendered_at_utc === "string" ? state.bundle.rendered_at_utc.replace(/[^0-9-]/g, "").slice(0, 10) : new Date().toISOString().slice(0, 10);
        downloadFile(document, "firmsafe-evidence-" + (stamp || "report") + ".csv", exporters.buildCsv(state), "text/csv;charset=utf-8");
      },
      printReport: () => triggerPrint(window)
    };
    const render = () => {
      createUi(document).clear(rootElement);
      rootElement.appendChild(renderViewer(store.getState(), actions, document));
    };
    store.subscribe(render);
    render();
  }

  if (typeof globalThis !== "undefined") {
    globalThis.FirmSafeViewer = {
      VERIFIER_VERSION: VERIFIER_VERSION,
      SCHEMA_VERSION: SCHEMA_VERSION,
      SCHEMA_VERSION_V2: SCHEMA_VERSION_V2,
      NOT_IN_SCHEMA_V01: NOT_IN_SCHEMA_V01,
      MAX_RECEIPT_BYTES: MAX_RECEIPT_BYTES,
      MAX_JSON_NESTING_DEPTH: MAX_JSON_NESTING_DEPTH,
      VerificationFailure: VerificationFailure,
      ViewerRuntimeError: ViewerRuntimeError,
      cryptoSha256: cryptoSha256,
      sha256Hex: sha256Hex,
      sha256Fallback: sha256Fallback,
      verifyReceiptInBrowser: verifyReceiptInBrowser,
      verifyReceiptDocument: verifyReceiptDocument,
      normalizeReceipt: normalizeReceipt,
      normalizeV01ToV02: normalizeV01ToV02,
      buildReceiptFromBytes: buildReceiptFromBytes,
      prepareEmbeddedReceipts: prepareEmbeddedReceipts,
      getDemoReceiptsFromBundle: getDemoReceiptsFromBundle,
      getDemoPresetFromBundle: getDemoPresetFromBundle,
      dropzoneController: dropzoneController,
      exporters: exporters,
      escapeCsvCell: escapeCsvCell,
      csvFromRows: csvFromRows,
      buildCsvRows: buildCsvRows,
      buildCsv: buildCsv,
      triggerPrint: triggerPrint,
      stateStore: stateStore,
      createStateStore: createStateStore,
      renderViewer: renderViewer,
      renderHeader: renderHeader,
      renderErrorBanner: renderErrorBanner,
      renderDropzone: renderDropzone,
      renderEmptyState: renderEmptyState,
      renderPersonaBar: renderPersonaBar,
      renderPersonaPanel: renderPersonaPanel,
      renderKpiStrip: renderKpiStrip,
      renderCrosswalkTab: renderCrosswalkTab,
      renderReviewDepthTab: renderReviewDepthTab,
      renderLicenseTab: renderLicenseTab,
      renderTimelineTab: renderTimelineTab,
      renderReceiptTab: renderReceiptTab,
      renderPrintDossier: renderPrintDossier,
      renderSuppressedAccordion: renderSuppressedAccordion,
      renderContinuityPanel: renderContinuityPanel,
      buildReviewDepthChart: buildReviewDepthChart,
      buildTrendChart: buildTrendChart,
      buildSparkline: buildSparkline,
      reviewDepthModel: reviewDepthModel,
      benchmarkReferenceLines: benchmarkReferenceLines,
      computeRunDiff: computeRunDiff,
      collectRunDiffItems: collectRunDiffItems,
      weightedModuleRate: weightedModuleRate,
      getKpiSeries: getKpiSeries,
      getTrendSeries: getTrendSeries,
      verificationLine: verificationLine,
      FRAMEWORK_DEFINITIONS: FRAMEWORK_DEFINITIONS,
      PERSONA_PRESETS: PERSONA_PRESETS,
      TAB_DEFINITIONS: TAB_DEFINITIONS,
      VERIFICATION_GATES: VERIFICATION_GATES,
      boot: boot
    };
  }

  if (typeof document !== "undefined") {
    const reportBootFailure = () => {
      const rootElement = document.getElementById("firmsafe-root");
      if (rootElement) rootElement.textContent = "[FIRMSAFE-VIEWER-ERROR] code=LOAD_BOOT_FAILED";
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => boot().catch(reportBootFailure));
    else boot().catch(reportBootFailure);
  }
})();
