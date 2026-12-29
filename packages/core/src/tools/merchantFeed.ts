import { buildReceipt, extractBaselineFindingIds } from "../receipt.ts";
import { safeFetch, validatePublicUrl } from "../ssrf.ts";
import { validateMerchantFeedInput } from "../validation.ts";
import {
  FetchLimitError,
  InvalidInputError,
  OperationalFetchError,
  SsrfBlockedError,
  type NotTestedItem,
  type ProofGateFinding,
  type ProofGateReceiptV1,
  type ToolExecutionOptions,
  type VerifyMerchantFeedInput,
} from "../types.ts";

const REQUIRED_COLUMNS = [
  "id",
  "title",
  "description",
  "link",
  "image_link",
  "availability",
  "price",
] as const;

function skippedComparisonReason(
  baselineIds: string[] | undefined,
  ambiguousHeader: boolean,
  missingHeader: boolean,
): string | undefined {
  if (baselineIds === undefined) return;
  if (ambiguousHeader) {
    return "Row checks were skipped; compare recovery against the last comparable receipt.";
  }
  if (missingHeader) {
    return "A required header is missing, so its values could not be checked. Use the last comparable receipt.";
  }
  if (REQUIRED_COLUMNS.some((col) => baselineIds.includes(`DUPLICATE_REQUIRED_HEADER:${col}`))) {
    return "The baseline skipped row checks because a required header was repeated. Use the last comparable receipt.";
  }
  if (REQUIRED_COLUMNS.some((col) => baselineIds.includes(`MISSING_REQUIRED_HEADER:${col}`))) {
    return "The baseline was missing a required header, so its values could not be checked. Use the last comparable receipt.";
  }
}

const AVAILABILITY_VALUES = new Set(["in_stock", "out_of_stock", "preorder", "backorder"]);
const CONDITION_VALUES = new Set(["new", "refurbished", "used"]);
const PRICE_RE = /^\d+(?:\.\d+)? [A-Z]{3}$/;
const MAX_FEED_ROWS = 5_000;
const MAX_SAMPLE_HEAD_CHECKS = 10;

function parseTsvRows(rawText: string): string[][] {
  const text = rawText.startsWith("\uFEFF") ? rawText.slice(1) : rawText;
  const rows: string[][] = [];
  let row: string[] = [];
  const priceColumns = new Set<number>();
  let field = "";
  let inQuotes = false;
  let i = 0;

  while (i < text.length) {
    const ch = text[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 2;
        } else {
          if (priceColumns.has(row.length)) {
            let suffix = i + 1;
            while (suffix < text.length && !/[\t\r\n]/u.test(text[suffix]!) && /\s/u.test(text[suffix]!)) {
              suffix++;
            }
            if (suffix < text.length && !/[\t\r\n]/u.test(text[suffix]!)) {
              throw new InvalidInputError("Unexpected text after a quoted TSV price field");
            }
            inQuotes = false;
            i = suffix;
            continue;
          }
          inQuotes = false;
          i++;
        }
      } else {
        field += ch;
        i++;
      }
    } else if (ch === '"' && field.length === 0) {
      inQuotes = true;
      i++;
    } else if (ch === "\t") {
      row.push(field);
      field = "";
      i++;
    } else if (ch === "\r" || ch === "\n") {
      row.push(field);
      field = "";
      if (row.some((cell) => cell !== "") || (rows.length > 0 && row.length > 1)) {
        if (rows.length === 0) {
          for (const [column, header] of row.entries()) {
            if (header.trim() === "price") priceColumns.add(column);
          }
        }
        rows.push(row);
      }
      row = [];
      if (ch === "\r" && text[i + 1] === "\n") {
        i += 2;
      } else {
        i++;
      }
    } else {
      field += ch;
      i++;
    }
  }

  if (inQuotes) {
    throw new InvalidInputError("TSV feed ends inside a quoted field");
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    if (row.some((cell) => cell !== "") || (rows.length > 0 && row.length > 1)) {
      rows.push(row);
    }
  }

  return rows;
}

function isValidHttpsPublicUrl(raw: string): boolean {
  if (!raw || /[\s\x00-\x1f\x7f]/.test(raw)) return false;
  try {
    const parsed = validatePublicUrl(raw);
    return parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export async function verifyMerchantFeed(
  input: VerifyMerchantFeedInput,
  options: ToolExecutionOptions = {},
): Promise<ProofGateReceiptV1> {
  validateMerchantFeedInput(input);

  const sampleHeadChecks = input.sample_head_checks ?? 0;

  let tsvContent = input.tsv_content ?? "";
  let feedSource = "inline:tsv";

  if (input.feed_url && input.tsv_content === undefined) {
    validatePublicUrl(input.feed_url);
    let res;
    try {
      res = await safeFetch(input.feed_url, {
        fetchImpl: options.fetchImpl,
        resolveHostIps: options.resolveHostIps,
        headers: { Accept: "text/tab-separated-values,text/plain;q=0.9,*/*;q=0.8" },
        maxBytes: 2_097_152,
        timeoutMs: 10_000,
        maxRedirects: 3,
      });
    } catch (error) {
      if (error instanceof SsrfBlockedError || error instanceof OperationalFetchError) {
        throw error;
      }
      if (error instanceof FetchLimitError) {
        if (error.code === "FETCH_TIMEOUT") {
          throw new OperationalFetchError(`Fetching feed_url timed out: ${error.message}`, 504);
        }
        throw error;
      }
      const message = error instanceof Error ? error.message : String(error);
      throw new OperationalFetchError(`Fetching feed_url failed: ${message}`, 502);
    }
    if (res.status >= 500) {
      throw new OperationalFetchError(
        `Upstream server error HTTP ${res.status} fetching feed_url`,
        502,
      );
    }
    if (res.status < 200 || res.status >= 300) {
      throw new InvalidInputError(`Fetching feed_url returned HTTP ${res.status}`);
    }
    tsvContent = res.bodyText;
    feedSource = res.url;
  }

  const rows = parseTsvRows(tsvContent);
  if (rows.length === 0) {
    throw new InvalidInputError("TSV feed is empty");
  }

  const header = rows[0]!.map((col) => col.trim());
  const dataRows = rows.slice(1);
  if (dataRows.length > MAX_FEED_ROWS) {
    throw new InvalidInputError(
      `Merchant feed exceeds maximum cap of ${MAX_FEED_ROWS} rows (received ${dataRows.length})`,
    );
  }

  const findings: ProofGateFinding[] = [];
  const notTested: NotTestedItem[] = [];
  const headerSet = new Set<string>();
  const repeatedHeaders = new Set<string>();
  for (const name of header) {
    if (headerSet.has(name)) repeatedHeaders.add(name);
    headerSet.add(name);
  }
  const ambiguousHeader = REQUIRED_COLUMNS.some((col) => repeatedHeaders.has(col));
  const missingHeader = REQUIRED_COLUMNS.some((col) => !headerSet.has(col));

  for (const col of REQUIRED_COLUMNS) {
    if (repeatedHeaders.has(col)) {
      findings.push({
        id: `DUPLICATE_REQUIRED_HEADER:${col}`,
        severity: "error",
        locator: "header",
        message: `Required Google Merchant header column '${col}' is repeated.`,
        remediation: `Keep exactly one '${col}' column in the TSV header row.`,
      });
    }
    if (!headerSet.has(col)) {
      findings.push({
        id: `MISSING_REQUIRED_HEADER:${col}`,
        severity: "error",
        locator: "header",
        message: `Required Google Merchant header column '${col}' is missing.`,
        remediation: `Add the '${col}' column to the TSV header row.`,
      });
    }
  }

  if (dataRows.length === 0) {
    findings.push({
      id: "EMPTY_FEED_ROWS",
      severity: "error",
      locator: "rows",
      message: "Feed header is present but contains zero product data rows.",
      remediation: "Include at least one product row in the TSV feed.",
    });
  }

  const seenIds = new Set<string>();
  const candidateLinks: string[] = [];
  const seenCandidateLinks = new Set<string>();

  for (let idx = 0; idx < dataRows.length; idx++) {
    const columns = dataRows[idx]!;
    const rowNumber = idx + 2;
    const rowLocator = `row-${rowNumber}`;

    if (columns.length !== header.length) {
      findings.push({
        id: `FIELD_COUNT_MISMATCH:${rowLocator}`,
        severity: "error",
        locator: rowLocator,
        message: `Row ${rowNumber} has ${columns.length} columns but header defines ${header.length}.`,
        remediation: "Ensure every TSV row has the exact same tab-separated column count as the header.",
      });
    }

    if (ambiguousHeader) continue;

    const record: Record<string, string> = {};
    for (let c = 0; c < header.length; c++) {
      const colName = header[c]!;
      record[colName] = columns[c] ?? "";
    }

    for (const col of REQUIRED_COLUMNS) {
      if (headerSet.has(col) && !(record[col] ?? "").trim()) {
        findings.push({
          id: `MISSING_REQUIRED_VALUE:${rowLocator}:${col}`,
          severity: "error",
          locator: `${rowLocator}:${col}`,
          message: `Row ${rowNumber} is missing required value for '${col}'.`,
          remediation: `Populate a valid '${col}' value for row ${rowNumber}.`,
        });
      }
    }

    const productId = (record["id"] ?? "").trim();
    if (productId) {
      if (seenIds.has(productId)) {
        findings.push({
          id: `DUPLICATE_ID:${rowLocator}:${productId}`,
          severity: "error",
          locator: `${rowLocator}:id`,
          message: `Row ${rowNumber} duplicates product id '${productId}'.`,
          remediation: "Assign a unique product 'id' to every row in the feed.",
        });
      } else {
        seenIds.add(productId);
      }
    }

    const title = record["title"] ?? "";
    if (title.length > 150) {
      findings.push({
        id: `VALUE_TOO_LONG:${rowLocator}:title`,
        severity: "error",
        locator: `${rowLocator}:title`,
        message: `Row ${rowNumber} title length (${title.length}) exceeds the 150-character maximum.`,
        remediation: "Shorten product title to 150 characters or fewer.",
      });
    }

    const description = record["description"] ?? "";
    if (description.length > 5000) {
      findings.push({
        id: `VALUE_TOO_LONG:${rowLocator}:description`,
        severity: "error",
        locator: `${rowLocator}:description`,
        message: `Row ${rowNumber} description length (${description.length}) exceeds the 5000-character maximum.`,
        remediation: "Shorten product description to 5000 characters or fewer.",
      });
    }

    const price = (record["price"] ?? "").trim();
    if (price && !PRICE_RE.test(price)) {
      findings.push({
        id: `INVALID_PRICE:${rowLocator}`,
        severity: "error",
        locator: `${rowLocator}:price`,
        message: `Row ${rowNumber} has invalid price syntax '${price}' (expected e.g. '19.99 USD').`,
        remediation: "Format price as a non-negative decimal followed by a space and an uppercase 3-letter ISO-4217 currency code.",
      });
    }

    const availability = (record["availability"] ?? "").trim();
    if (availability && !AVAILABILITY_VALUES.has(availability)) {
      findings.push({
        id: `INVALID_AVAILABILITY:${rowLocator}`,
        severity: "error",
        locator: `${rowLocator}:availability`,
        message: `Row ${rowNumber} has unsupported availability '${availability}'.`,
        remediation: "Use one of: in_stock, out_of_stock, preorder, backorder.",
      });
    }

    const condition = (record["condition"] ?? "").trim();
    if (condition && !CONDITION_VALUES.has(condition)) {
      findings.push({
        id: `INVALID_CONDITION:${rowLocator}`,
        severity: "error",
        locator: `${rowLocator}:condition`,
        message: `Row ${rowNumber} has unsupported condition '${condition}'.`,
        remediation: "Use one of: new, refurbished, used.",
      });
    }

    for (const urlCol of ["link", "image_link"] as const) {
      const value = (record[urlCol] ?? "").trim();
      if (value) {
        if (!isValidHttpsPublicUrl(value)) {
          findings.push({
            id: `INVALID_HTTPS_URL:${rowLocator}:${urlCol}`,
            severity: "error",
            locator: `${rowLocator}:${urlCol}`,
            message: `Row ${rowNumber} '${urlCol}' must be a valid public https:// URL (observed '${value}').`,
            remediation: `Update '${urlCol}' to a valid public https:// URL.`,
          });
        } else if (urlCol === "link" && !seenCandidateLinks.has(value)) {
          seenCandidateLinks.add(value);
          candidateLinks.push(value);
        }
      }
    }
  }

  // Optional bounded HEAD checks
  let checkedHeadCount = 0;
  if (!ambiguousHeader && sampleHeadChecks > 0) {
    const sample = candidateLinks.slice(0, sampleHeadChecks);
    for (const url of sample) {
      checkedHeadCount++;
      try {
        const res = await safeFetch(url, {
          fetchImpl: options.fetchImpl,
          resolveHostIps: options.resolveHostIps,
          method: "HEAD",
          maxBytes: 65_536,
          timeoutMs: 8_000,
          maxRedirects: 3,
        });
        if (res.status >= 500) {
          throw new OperationalFetchError(
            `Upstream server error HTTP ${res.status} for HEAD ${url}`,
            502,
          );
        }
        if (res.status < 200 || res.status >= 400) {
          findings.push({
            id: `SAMPLE_LINK_UNREACHABLE:${url}`,
            severity: "error",
            locator: url,
            message: `HEAD ${url} returned HTTP ${res.status}.`,
            remediation: "Ensure product landing page returns HTTP 2xx/3xx and does not 404 or 5xx.",
          });
        }
      } catch (error) {
        if (error instanceof SsrfBlockedError || error instanceof OperationalFetchError) {
          throw error;
        }
        if (error instanceof FetchLimitError) {
          if (error.code === "FETCH_TIMEOUT") {
            throw new OperationalFetchError(`HEAD ${url} timed out: ${error.message}`, 504);
          }
          throw error;
        }
        const message = error instanceof Error ? error.message : String(error);
        throw new OperationalFetchError(`HEAD ${url} failed: ${message}`, 502);
      }
    }
  }

  const uncheckedLinks = candidateLinks.length - checkedHeadCount;
  notTested.push(
    {
      item: "Live product URL and image accessibility",
      reason:
        ambiguousHeader
          ? `A required header is repeated; skipped ${sampleHeadChecks} requested product HEAD check(s). No live product or image URL was checked.`
          : checkedHeadCount > 0
            ? `Issued HEAD checks for ${checkedHeadCount} unique product link(s); ${uncheckedLinks} remaining link(s) and all image_link URLs were not fetched.`
            : "sample_head_checks was 0; no live product or image URL was fetched.",
    },
    {
      item: "Image dimensions, landing-page price agreement, and Merchant Center policy approval",
      reason: "Static TSV preflight does not inspect image bytes, scrape storefront prices, or access Google Merchant Center account state.",
    },
  );

  if (ambiguousHeader) {
    notTested.push({
      item: "Product row values",
      reason: "A required header is repeated, so row values are ambiguous. Row-width checks still ran.",
    });
  }

  const reason = skippedComparisonReason(extractBaselineFindingIds(input), ambiguousHeader, missingHeader);
  if (reason) {
    notTested.push({ item: "Baseline comparison", reason });
  }

  const errorCount = findings.filter((f) => f.severity === "error").length;
  const summary =
    errorCount === 0
      ? `Merchant feed preflight passed across ${dataRows.length} product row(s) (${checkedHeadCount} HEAD check(s)).`
      : `Merchant feed preflight across ${dataRows.length} product row(s) produced ${errorCount} error(s).`;

  return buildReceipt({
    tool: "verify_merchant_feed",
    target: {
      source: feedSource,
      row_count: dataRows.length,
      sample_head_checks: sampleHeadChecks,
      content: tsvContent,
    },
    summary,
    findings,
    notTested,
    baselineInput: reason ? { timestamp_utc: input.timestamp_utc } : input,
  });
}
