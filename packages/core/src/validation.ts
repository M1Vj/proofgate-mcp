import {
  InvalidInputError,
  type ProofGateToolName,
} from "./types.ts";

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/i;

const BASELINE_KEYS = ["baseline_finding_ids", "baseline_receipt", "timestamp_utc"] as const;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: readonly string[],
  context: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(obj)) {
    if (!allowedSet.has(key)) {
      throw new InvalidInputError(`${context} contains unsupported property '${key}'`);
    }
  }
}

// Deliberately accept a documented UTC date-time profile, not Date.parse's
// implementation-defined spellings or calendar rollover.
function isUtcTimestamp(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const match = /^(\d{4})-(\d{2})-(\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|\+00:00)$/.exec(value);
  if (!match || match[0] !== value) return false;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  const limit = days[month - 1];
  return limit !== undefined && day >= 1 && day <= limit;
}

function validateBaselineFields(obj: Record<string, unknown>): void {
  if (obj["baseline_finding_ids"] !== undefined) {
    if (
      !Array.isArray(obj["baseline_finding_ids"]) ||
      !obj["baseline_finding_ids"].every((id) => typeof id === "string")
    ) {
      throw new InvalidInputError("baseline_finding_ids must be an array of strings");
    }
  }

  if (obj["baseline_receipt"] !== undefined) {
    if (!isPlainObject(obj["baseline_receipt"])) {
      throw new InvalidInputError("baseline_receipt must be an object");
    }
    const findings = obj["baseline_receipt"]["findings"];
    if (findings !== undefined) {
      if (
        !Array.isArray(findings) ||
        !findings.every((item) => isPlainObject(item) && typeof item["id"] === "string")
      ) {
        throw new InvalidInputError("baseline_receipt.findings must be an array of objects with string id");
      }
    }
  }

  const timestamp = obj["timestamp_utc"];
  if (timestamp !== undefined && !isUtcTimestamp(timestamp)) {
    throw new InvalidInputError("timestamp_utc must be a valid UTC date-time (YYYY-MM-DDTHH:mm:ss[.fraction]Z or +00:00)");
  }
}

function validateStringMap(value: unknown, fieldName: string): void {
  if (!isPlainObject(value)) {
    throw new InvalidInputError(`${fieldName} must be an object mapping strings to strings`);
  }
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry !== "string") {
      throw new InvalidInputError(`${fieldName}['${key}'] must be a string`);
    }
  }
}

function validateStringArrayMap(value: unknown, fieldName: string): void {
  if (!isPlainObject(value)) {
    throw new InvalidInputError(`${fieldName} must be an object mapping strings to string arrays`);
  }
  for (const [key, entry] of Object.entries(value)) {
    if (!Array.isArray(entry) || !entry.every((item) => typeof item === "string")) {
      throw new InvalidInputError(`${fieldName}['${key}'] must be an array of strings`);
    }
  }
}

export function effectiveClaimKey(claimId: string | undefined, index: number): string {
  const explicit = claimId?.trim();
  return explicit ? explicit : `claim-${index + 1}`;
}

export function validateClaimGroundingInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(args, ["sources", "claims", "normalize_whitespace", ...BASELINE_KEYS], "verify_claim_grounding");
  validateBaselineFields(args);

  if (args["normalize_whitespace"] !== undefined && typeof args["normalize_whitespace"] !== "boolean") {
    throw new InvalidInputError("normalize_whitespace must be a boolean");
  }

  const sources = args["sources"];
  if (!Array.isArray(sources)) {
    throw new InvalidInputError("sources must be an array of { id, text } objects");
  }
  const sourceIds = new Set<string>();
  for (let i = 0; i < sources.length; i++) {
    const src = sources[i];
    if (!isPlainObject(src) || typeof src["id"] !== "string" || !src["id"].trim() || typeof src["text"] !== "string") {
      throw new InvalidInputError(`sources[${i}] must contain a non-empty string id and string text`);
    }
    if (sourceIds.has(src["id"])) {
      throw new InvalidInputError(`sources[${i}].id duplicates an earlier source ID`);
    }
    sourceIds.add(src["id"]);
  }

  const claims = args["claims"];
  if (!Array.isArray(claims) || claims.length === 0) {
    throw new InvalidInputError("claims must be a non-empty array");
  }
  const claimKeys = new Set<string>();
  for (let i = 0; i < claims.length; i++) {
    const claim = claims[i];
    if (!isPlainObject(claim)) {
      throw new InvalidInputError(`claims[${i}] must be an object`);
    }
    if (typeof claim["source_id"] !== "string" || claim["source_id"].trim().length === 0) {
      throw new InvalidInputError(`claims[${i}].source_id must be a non-empty string`);
    }
    if (typeof claim["verbatim_quote"] !== "string") {
      throw new InvalidInputError(`claims[${i}].verbatim_quote must be a string`);
    }
    if (claim["claim_id"] !== undefined && typeof claim["claim_id"] !== "string") {
      throw new InvalidInputError(`claims[${i}].claim_id must be a string`);
    }
    const key = effectiveClaimKey(claim["claim_id"], i);
    if (claimKeys.has(key)) {
      throw new InvalidInputError(`claims[${i}].claim_id duplicates an effective claim ID`);
    }
    claimKeys.add(key);
    if (claim["expected_offset"] !== undefined) {
      const offset = claim["expected_offset"];
      if (typeof offset !== "number" || !Number.isInteger(offset) || offset < 0) {
        throw new InvalidInputError(`claims[${i}].expected_offset must be a non-negative integer`);
      }
    }
  }
}

export function validateEmailAuthInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(args, ["domain", "dkim_selectors", "snapshot", "doh_endpoint", ...BASELINE_KEYS], "verify_email_auth");
  validateBaselineFields(args);

  if (typeof args["domain"] !== "string" || !DOMAIN_RE.test(args["domain"].trim().replace(/\.$/, ""))) {
    throw new InvalidInputError(`Invalid domain name: '${String(args["domain"] ?? "")}'`);
  }

  if (args["dkim_selectors"] !== undefined) {
    const selectors = args["dkim_selectors"];
    if (!Array.isArray(selectors)) {
      throw new InvalidInputError("dkim_selectors must be an array of strings");
    }
    const seen = new Set<string>();
    for (let i = 0; i < selectors.length; i++) {
      const sel = selectors[i];
      if (typeof sel !== "string" || !SELECTOR_RE.test(sel.trim())) {
        throw new InvalidInputError(`Invalid DKIM selector syntax at dkim_selectors[${i}]: '${String(sel ?? "")}'`);
      }
      const normalized = sel.trim().toLowerCase();
      if (seen.has(normalized)) {
        throw new InvalidInputError(`Duplicate DKIM selector at dkim_selectors[${i}]`);
      }
      seen.add(normalized);
    }
  }

  if (args["doh_endpoint"] !== undefined) {
    if (typeof args["doh_endpoint"] !== "string" || args["doh_endpoint"].trim().length === 0) {
      throw new InvalidInputError("doh_endpoint must be a non-empty string");
    }
  }

  if (args["snapshot"] !== undefined) {
    const snap = args["snapshot"];
    if (!isPlainObject(snap)) {
      throw new InvalidInputError("snapshot must be an object");
    }
    if (snap["spf"] !== undefined && (!Array.isArray(snap["spf"]) || !snap["spf"].every((r) => typeof r === "string"))) {
      throw new InvalidInputError("snapshot.spf must be an array of strings");
    }
    if (snap["dmarc"] !== undefined && (!Array.isArray(snap["dmarc"]) || !snap["dmarc"].every((r) => typeof r === "string"))) {
      throw new InvalidInputError("snapshot.dmarc must be an array of strings");
    }
    const dkim = snap["dkim"];
    if (dkim !== undefined) {
      validateStringArrayMap(dkim, "snapshot.dkim");
      const selectors = new Set<string>();
      for (const key of Object.keys(dkim as Record<string, unknown>)) {
        const normalized = key.toLowerCase();
        if (selectors.has(normalized)) {
          throw new InvalidInputError("snapshot.dkim contains duplicate case-insensitive selector keys");
        }
        selectors.add(normalized);
      }
    }
    const spfIncludes = snap["spf_includes"];
    if (spfIncludes !== undefined) {
      validateStringArrayMap(spfIncludes, "snapshot.spf_includes");
      const includeDomains = new Set<string>();
      for (const key of Object.keys(spfIncludes as Record<string, unknown>)) {
        const normalized = key.toLowerCase().replace(/\.$/, "");
        if (includeDomains.has(normalized)) {
          throw new InvalidInputError("snapshot.spf_includes contains duplicate normalized domain keys");
        }
        includeDomains.add(normalized);
      }
    }
  }
}

export function validateWebReleaseInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(
    args,
    [
      "url",
      "html",
      "status_code",
      "headers",
      "expected_canonical",
      "check_robots_txt",
      "check_llms_txt",
      "robots_txt_content",
      "llms_txt_content",
      "form_contract",
      ...BASELINE_KEYS,
    ],
    "verify_web_release",
  );
  validateBaselineFields(args);

  if (args["url"] !== undefined && (typeof args["url"] !== "string" || args["url"].trim().length === 0)) {
    throw new InvalidInputError("url must be a non-empty string");
  }
  if (args["html"] !== undefined && typeof args["html"] !== "string") {
    throw new InvalidInputError("html must be a string");
  }
  if (args["url"] === undefined && args["html"] === undefined) {
    throw new InvalidInputError("Either 'url' or 'html' must be supplied");
  }
  if (args["status_code"] !== undefined) {
    const code = args["status_code"];
    if (typeof code !== "number" || !Number.isInteger(code) || code < 100 || code > 599) {
      throw new InvalidInputError("status_code must be an HTTP integer between 100 and 599");
    }
  }
  if (args["headers"] !== undefined) {
    validateStringMap(args["headers"], "headers");
  }
  if (args["expected_canonical"] !== undefined && typeof args["expected_canonical"] !== "string") {
    throw new InvalidInputError("expected_canonical must be a string");
  }
  if (args["check_robots_txt"] !== undefined && typeof args["check_robots_txt"] !== "boolean") {
    throw new InvalidInputError("check_robots_txt must be a boolean");
  }
  if (args["check_llms_txt"] !== undefined && typeof args["check_llms_txt"] !== "boolean") {
    throw new InvalidInputError("check_llms_txt must be a boolean");
  }
  if (args["robots_txt_content"] !== undefined && typeof args["robots_txt_content"] !== "string") {
    throw new InvalidInputError("robots_txt_content must be a string");
  }
  if (args["llms_txt_content"] !== undefined && typeof args["llms_txt_content"] !== "string") {
    throw new InvalidInputError("llms_txt_content must be a string");
  }
  if (args["form_contract"] !== undefined) {
    const fc = args["form_contract"];
    if (!isPlainObject(fc)) {
      throw new InvalidInputError("form_contract must be an object");
    }
    if (fc["form_id"] !== undefined && typeof fc["form_id"] !== "string") {
      throw new InvalidInputError("form_contract.form_id must be a string");
    }
    if (fc["action"] !== undefined && typeof fc["action"] !== "string") {
      throw new InvalidInputError("form_contract.action must be a string");
    }
    if (fc["method"] !== undefined && typeof fc["method"] !== "string") {
      throw new InvalidInputError("form_contract.method must be a string");
    }
    if (
      fc["required_inputs"] !== undefined &&
      (!Array.isArray(fc["required_inputs"]) || !fc["required_inputs"].every((v) => typeof v === "string"))
    ) {
      throw new InvalidInputError("form_contract.required_inputs must be an array of strings");
    }
  }
}

export function validateHreflangLiveInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(args, ["urls", "pages", ...BASELINE_KEYS], "verify_hreflang_live");
  validateBaselineFields(args);

  if (args["urls"] !== undefined && !Array.isArray(args["urls"])) {
    throw new InvalidInputError("urls must be an array of URL strings");
  }
  if (args["pages"] !== undefined && !Array.isArray(args["pages"])) {
    throw new InvalidInputError("pages must be an array of { url, html } objects");
  }

  const hasUrls = Array.isArray(args["urls"]) && args["urls"].length > 0;
  const hasPages = Array.isArray(args["pages"]) && args["pages"].length > 0;
  if (!hasUrls && !hasPages) {
    throw new InvalidInputError("Either non-empty 'urls' or non-empty 'pages' must be supplied");
  }
  if (hasUrls && hasPages) {
    throw new InvalidInputError("Supply either 'urls' or 'pages', not both simultaneously");
  }

  if (hasUrls) {
    const urls = args["urls"] as unknown[];
    if (urls.length > 25) {
      throw new InvalidInputError(`Hreflang cluster exceeds maximum cap of 25 pages (received ${urls.length})`);
    }
    for (let i = 0; i < urls.length; i++) {
      if (typeof urls[i] !== "string" || (urls[i] as string).trim().length === 0) {
        throw new InvalidInputError(`urls[${i}] must be a non-empty string`);
      }
    }
  } else {
    const pages = args["pages"] as unknown[];
    if (pages.length > 25) {
      throw new InvalidInputError(`Hreflang cluster exceeds maximum cap of 25 pages (received ${pages.length})`);
    }
    for (let i = 0; i < pages.length; i++) {
      const page = pages[i];
      if (!isPlainObject(page) || typeof page["url"] !== "string" || typeof page["html"] !== "string") {
        throw new InvalidInputError(`pages[${i}] must contain string url and string html`);
      }
      if (page["status"] !== undefined) {
        const status = page["status"];
        if (typeof status !== "number" || !Number.isInteger(status) || status < 100 || status > 599) {
          throw new InvalidInputError(`pages[${i}].status must be an HTTP integer between 100 and 599`);
        }
      }
      if (page["headers"] !== undefined) {
        validateStringMap(page["headers"], `pages[${i}].headers`);
      }
    }
  }
}

export function validateMerchantFeedInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(args, ["tsv_content", "feed_url", "sample_head_checks", ...BASELINE_KEYS], "verify_merchant_feed");
  validateBaselineFields(args);

  if (args["tsv_content"] !== undefined && typeof args["tsv_content"] !== "string") {
    throw new InvalidInputError("tsv_content must be a string");
  }
  if (args["feed_url"] !== undefined && (typeof args["feed_url"] !== "string" || args["feed_url"].trim().length === 0)) {
    throw new InvalidInputError("feed_url must be a non-empty string");
  }
  if (args["tsv_content"] === undefined && args["feed_url"] === undefined) {
    throw new InvalidInputError("Either 'tsv_content' or 'feed_url' must be supplied");
  }
  if (args["tsv_content"] !== undefined && args["feed_url"] !== undefined) {
    throw new InvalidInputError("Provide either 'tsv_content' or 'feed_url', not both");
  }
  if (args["sample_head_checks"] !== undefined) {
    const count = args["sample_head_checks"];
    if (typeof count !== "number" || !Number.isInteger(count) || count < 0 || count > 10) {
      throw new InvalidInputError("sample_head_checks must be an integer between 0 and 10");
    }
  }
}

export function validateToolInput(name: ProofGateToolName, args: unknown): void {
  switch (name) {
    case "verify_claim_grounding":
      validateClaimGroundingInput(args);
      return;
    case "verify_email_auth":
      validateEmailAuthInput(args);
      return;
    case "verify_web_release":
      validateWebReleaseInput(args);
      return;
    case "verify_hreflang_live":
      validateHreflangLiveInput(args);
      return;
    case "verify_merchant_feed":
      validateMerchantFeedInput(args);
      return;
    default: {
      const exhaustive: never = name;
      throw new InvalidInputError(`Unknown tool: ${String(exhaustive)}`);
    }
  }
}
