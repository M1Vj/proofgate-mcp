import { parseHtmlHead } from "../html.ts";
import { buildReceipt, sha256Hex } from "../receipt.ts";
import { safeFetch, validatePublicUrl } from "../ssrf.ts";
import { validateHreflangLiveInput } from "../validation.ts";
import {
  FetchLimitError,
  InvalidInputError,
  OperationalFetchError,
  SsrfBlockedError,
  type NotTestedItem,
  type ProofGateFinding,
  type ProofGateReceiptV1,
  type ToolExecutionOptions,
  type VerifyHreflangLiveInput,
} from "../types.ts";

interface NormalizedResponseHeaders {
  "content-type": string | null;
  link: string | null;
  "x-robots-tag": string | null;
}

interface CapturedHreflangPage {
  url: string;
  html: string;
  status: number;
  headers: NormalizedResponseHeaders;
}

function extractNormalizedHeaders(
  input?: Headers | Record<string, string>,
): NormalizedResponseHeaders {
  const map = new Map<string, string>();
  if (input instanceof Headers) {
    input.forEach((value, key) => {
      map.set(key.toLowerCase(), value.trim());
    });
  } else if (input) {
    for (const [key, value] of Object.entries(input)) {
      if (typeof value === "string") {
        map.set(key.toLowerCase(), value.trim());
      }
    }
  }
  const pick = (name: string): string | null => {
    const value = map.get(name);
    return value && value.length > 0 ? value : null;
  };
  return {
    "content-type": pick("content-type"),
    link: pick("link"),
    "x-robots-tag": pick("x-robots-tag"),
  };
}

const MAX_CLUSTER_URLS = 25;
// RFC 5646 practical BCP-47 grammar for hreflang: language[-script][-region][-variant]*
const BCP47_HREFLANG_RE =
  /^[a-z]{2,3}(?:-[a-z]{4})?(?:-(?:[a-z]{2}|\d{3}))?(?:-(?:[a-z0-9]{5,8}|\d[a-z0-9]{3}))*$/i;

function isValidHreflangTag(tag: string): boolean {
  const lower = tag.trim().toLowerCase();
  if (lower === "x-default") return true;
  return BCP47_HREFLANG_RE.test(lower);
}

function normalizePageUrl(raw: string): string {
  const parsed = new URL(raw.trim());
  parsed.hash = "";
  return parsed.toString();
}

function isValidWebHref(raw: string): boolean {
  if (!raw || /[\s\x00-\x1f\x7f]/.test(raw)) return false;
  try {
    const parsed = new URL(raw);
    return (parsed.protocol === "http:" || parsed.protocol === "https:") && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

interface ParsedAlternate {
  hreflang: string;
  href: string;
}

export async function verifyHreflangLive(
  input: VerifyHreflangLiveInput,
  options: ToolExecutionOptions = {},
): Promise<ProofGateReceiptV1> {
  validateHreflangLiveInput(input);

  const hasUrls = Array.isArray(input.urls) && input.urls.length > 0;

  const findings: ProofGateFinding[] = [];
  const notTested: NotTestedItem[] = [];
  const loadedPages = new Map<string, { url: string; alternates: ParsedAlternate[] }>();
  const uninspectedTargets = new Set<string>();
  const hasPartialFailure = false;

  const rawPages: CapturedHreflangPage[] = [];
  let normalizedRequestedUrls: string[] = [];

  if (hasUrls) {
    // Validate ALL URLs through SSRF guard and reject duplicate normalized URLs before fetching any page
    const validatedUrls = input.urls!.map((raw) => validatePublicUrl(raw).toString());
    const seenRequestedUrls = new Set<string>();
    for (const raw of validatedUrls) {
      const norm = normalizePageUrl(raw);
      if (seenRequestedUrls.has(norm)) {
        throw new InvalidInputError(`Duplicate normalized URL in urls: '${norm}'`);
      }
      seenRequestedUrls.add(norm);
    }
    normalizedRequestedUrls = [...seenRequestedUrls].sort();

    const fetchedByFinalUrl = new Map<string, CapturedHreflangPage>();

    for (const url of validatedUrls) {
      let res;
      try {
        res = await safeFetch(url, {
          fetchImpl: options.fetchImpl,
          resolveHostIps: options.resolveHostIps,
          headers: { Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8" },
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
            throw new OperationalFetchError(`Failed to fetch '${url}': ${error.message}`, 504);
          }
          throw error;
        }
        const message = error instanceof Error ? error.message : String(error);
        throw new OperationalFetchError(`Failed to fetch '${url}': ${message}`, 502);
      }

      if (res.status >= 500) {
        throw new OperationalFetchError(
          `Upstream server error HTTP ${res.status} fetching '${url}'`,
          502,
        );
      }
      if (res.status < 200 || res.status >= 300) {
        findings.push({
          id: `HREFLANG_FETCH_FAILED:${normalizePageUrl(url)}`,
          severity: "error",
          locator: url,
          message: `Fetching '${url}' returned HTTP ${res.status}.`,
          remediation: "Ensure every URL in the hreflang cluster returns HTTP 200.",
        });
        continue;
      }

      const normFinalUrl = normalizePageUrl(res.url);
      const captured: CapturedHreflangPage = {
        url: normFinalUrl,
        html: res.bodyText,
        status: res.status,
        headers: extractNormalizedHeaders(res.headers),
      };
      const existing = fetchedByFinalUrl.get(normFinalUrl);
      if (existing) {
        const sameContent =
          existing.html === captured.html &&
          existing.status === captured.status &&
          existing.headers["content-type"] === captured.headers["content-type"] &&
          existing.headers.link === captured.headers.link &&
          existing.headers["x-robots-tag"] === captured.headers["x-robots-tag"];
        if (!sameContent) {
          throw new InvalidInputError(
            `Multiple URLs resolved to duplicate normalized URL '${normFinalUrl}' with conflicting responses`,
          );
        }
        continue;
      }
      fetchedByFinalUrl.set(normFinalUrl, captured);
      rawPages.push(captured);
    }
  } else {
    const seenNormalizedUrls = new Set<string>();
    for (let i = 0; i < input.pages!.length; i++) {
      const page = input.pages![i]!;
      if (!isValidWebHref(page.url)) {
        throw new InvalidInputError(`pages[${i}].url must be a valid http/https URL: '${page.url}'`);
      }
      const normUrl = normalizePageUrl(page.url);
      if (seenNormalizedUrls.has(normUrl)) {
        throw new InvalidInputError(`Duplicate normalized URL in pages: '${normUrl}'`);
      }
      seenNormalizedUrls.add(normUrl);
      rawPages.push({
        url: normUrl,
        html: page.html,
        status: page.status ?? 200,
        headers: extractNormalizedHeaders(page.headers),
      });
    }
  }

  // Sort pages deterministically by normalized URL so input order never changes findings or hashes
  rawPages.sort((a, b) => (a.url < b.url ? -1 : a.url > b.url ? 1 : 0));

  // Parse <head> alternates for each page
  for (const page of rawPages) {
    const head = parseHtmlHead(page.html);
    if (head.headCount !== 1 || !head.headClosed) {
      findings.push({
        id: `HREFLANG_MISSING_HEAD:${page.url}`,
        severity: "error",
        locator: page.url,
        message: `Page '${page.url}' does not have one properly closed <head> element.`,
        remediation: "Ensure the rendered HTML contains exactly one closed <head>...</head> element.",
      });
    }

    const validAlternates: ParsedAlternate[] = [];
    const seenPairs = new Set<string>();
    const byLocale = new Map<string, Set<string>>();
    const byHref = new Map<string, Set<string>>();

    for (let idx = 0; idx < head.linkTags.length; idx++) {
      const link = head.linkTags[idx]!;
      const relTokens = (link.attrs["rel"] ?? [])
        .flatMap((v) => v.split(/\s+/))
        .map((t) => t.toLowerCase());
      if (!relTokens.includes("alternate")) continue;

      const hreflangValues = link.attrs["hreflang"] ?? [];
      const hrefValues = link.attrs["href"] ?? [];

      // Ignore non-hreflang alternates like RSS feeds (<link rel="alternate" type="application/rss+xml">)
      if (hreflangValues.length === 0) continue;

      if (
        hreflangValues.length !== 1 ||
        hrefValues.length !== 1 ||
        !hreflangValues[0]!.trim() ||
        !hrefValues[0]!.trim()
      ) {
        findings.push({
          id: `HREFLANG_INVALID_TAG:${page.url}:tag-${idx + 1}`,
          severity: "error",
          locator: `${page.url}#link-${idx + 1}`,
          message: `Alternate link #${idx + 1} on '${page.url}' has missing or ambiguous hreflang/href attributes.`,
          remediation: "Provide exactly one non-empty hreflang and one absolute href attribute per alternate link.",
        });
        continue;
      }

      const rawTag = hreflangValues[0]!.trim();
      const rawHref = hrefValues[0]!.trim();

      if (!isValidHreflangTag(rawTag)) {
        findings.push({
          id: `HREFLANG_INVALID_BCP47:${page.url}:${rawTag}`,
          severity: "error",
          locator: `${page.url}#hreflang:${rawTag}`,
          message: `Invalid BCP-47 hreflang tag '${rawTag}' on '${page.url}'.`,
          remediation: "Use valid BCP-47 language/region tags (e.g., 'en', 'en-US', 'zh-Hans-CN', or 'x-default').",
        });
      }

      if (!isValidWebHref(rawHref)) {
        findings.push({
          id: `HREFLANG_INVALID_URL:${page.url}:${rawTag}`,
          severity: "error",
          locator: `${page.url}#hreflang:${rawTag}`,
          message: `Hreflang '${rawTag}' on '${page.url}' points to an invalid URL '${rawHref}'.`,
          remediation: "Use fully-qualified http:// or https:// URLs in hreflang href attributes.",
        });
        continue;
      }

      const normTag = rawTag.toLowerCase();
      const normHref = normalizePageUrl(rawHref);
      const pairKey = `${normTag}\0${normHref}`;

      if (seenPairs.has(pairKey)) {
        findings.push({
          id: `HREFLANG_DUPLICATE_TAG:${page.url}:${normTag}`,
          severity: "error",
          locator: `${page.url}#hreflang:${normTag}`,
          message: `Duplicate alternate tag for hreflang '${normTag}' -> '${normHref}' on '${page.url}'.`,
          remediation: "Remove repeated identical hreflang link elements.",
        });
      }
      seenPairs.add(pairKey);

      const hrefSet = byLocale.get(normTag) ?? new Set<string>();
      hrefSet.add(normHref);
      byLocale.set(normTag, hrefSet);

      const localeSet = byHref.get(normHref) ?? new Set<string>();
      localeSet.add(normTag);
      byHref.set(normHref, localeSet);

      validAlternates.push({ hreflang: normTag, href: normHref });
    }

    // Check conflicting locales on this page
    for (const [locale, hrefs] of byLocale.entries()) {
      if (hrefs.size > 1) {
        findings.push({
          id: `HREFLANG_CONFLICTING_LOCALE:${page.url}:${locale}`,
          severity: "error",
          locator: `${page.url}#hreflang:${locale}`,
          message: `Hreflang '${locale}' on '${page.url}' maps to multiple conflicting URLs: ${[...hrefs].sort().join(", ")}.`,
          remediation: "Map each hreflang value to exactly one canonical URL per cluster.",
        });
      }
    }

    // Check conflicting targets on this page (x-default + one locale sharing a URL is allowed)
    for (const [href, locales] of byHref.entries()) {
      const allowedXDefaultAlias = locales.has("x-default") && locales.size === 2;
      if (locales.size > 1 && !allowedXDefaultAlias) {
        findings.push({
          id: `HREFLANG_CONFLICTING_TARGET:${page.url}:${href}`,
          severity: "error",
          locator: `${page.url}#target:${href}`,
          message: `URL '${href}' is assigned multiple conflicting hreflang tags (${[...locales].sort().join(", ")}) on '${page.url}'.`,
          remediation: "Avoid pointing multiple distinct language locales to the same URL unless pairing with x-default.",
        });
      }
    }

    loadedPages.set(page.url, { url: page.url, alternates: validAlternates });
  }

  // Cluster-wide checks: self-reference, reciprocal return links, x-default advisory
  let clusterHasXDefault = false;

  for (const [pageUrl, pageData] of loadedPages.entries()) {
    const hasSelfRef = pageData.alternates.some((alt) => alt.href === pageUrl);
    if (!hasSelfRef) {
      findings.push({
        id: `HREFLANG_MISSING_SELF_REF:${pageUrl}`,
        severity: "error",
        locator: pageUrl,
        message: `Page '${pageUrl}' is missing a self-referencing hreflang alternate link.`,
        remediation: `Include an alternate link on '${pageUrl}' pointing back to '${pageUrl}' with its own locale.`,
      });
    }

    if (pageData.alternates.some((alt) => alt.hreflang === "x-default")) {
      clusterHasXDefault = true;
    }

    const selfLocales = new Set(
      pageData.alternates
        .filter((alt) => alt.href === pageUrl && alt.hreflang !== "x-default")
        .map((alt) => alt.hreflang),
    );

    const checkedTargets = new Set<string>();
    for (const alt of pageData.alternates) {
      if (alt.href === pageUrl || checkedTargets.has(alt.href)) continue;
      checkedTargets.add(alt.href);

      const targetPage = loadedPages.get(alt.href);
      if (!targetPage) {
        uninspectedTargets.add(alt.href);
        findings.push({
          id: `HREFLANG_UNINSPECTED_TARGET:${pageUrl}->${alt.href}`,
          severity: "warning",
          locator: pageUrl,
          message: `Target '${alt.href}' referenced by '${pageUrl}' was not included in the inspected page set; reciprocal link could not be verified.`,
          remediation: "Include all pages of the hreflang cluster in the verification request.",
        });
        continue;
      }

      const returnLinks = targetPage.alternates.filter((tAlt) => tAlt.href === pageUrl);
      const hasReciprocal =
        returnLinks.length > 0 &&
        (selfLocales.size === 0 ||
          returnLinks.some((tAlt) => selfLocales.has(tAlt.hreflang) || tAlt.hreflang === "x-default"));

      if (!hasReciprocal) {
        findings.push({
          id: `HREFLANG_MISSING_RECIPROCAL:${pageUrl}->${alt.href}`,
          severity: "error",
          locator: targetPage.url,
          message: `Missing reciprocal hreflang return link from '${alt.href}' back to '${pageUrl}'.`,
          remediation: `Add a matching <link rel="alternate" hreflang="..." href="${pageUrl}"> tag to '${alt.href}'.`,
        });
      }
    }
  }

  if (loadedPages.size > 0 && !clusterHasXDefault) {
    findings.push({
      id: "HREFLANG_MISSING_X_DEFAULT",
      severity: "info",
      locator: "cluster",
      message: "Cluster does not declare an optional 'x-default' fallback alternate link.",
      remediation: "Consider adding <link rel=\"alternate\" hreflang=\"x-default\" href=\"...\"> for unmatched language/region users.",
    });
  }

  if (uninspectedTargets.size > 0) {
    notTested.push({
      item: "Out-of-cluster hreflang targets",
      reason: `Referenced URLs outside the supplied cluster were not fetched: ${[...uninspectedTargets].sort().join(", ")}.`,
    });
  }

  notTested.push(
    {
      item: "HTTP Link header and XML sitemap hreflang annotations",
      reason: "Only HTML <head> <link rel=\"alternate\" hreflang=\"...\"> elements are inspected.",
    },
    {
      item: "Page content language and Search Console indexing",
      reason: "Actual body text language detection and search-engine indexing/ranking are out of scope.",
    },
  );

  const errorCount = findings.filter((f) => f.severity === "error").length;
  const summary =
    errorCount === 0 && !hasPartialFailure
      ? `Hreflang cluster preflight passed across ${loadedPages.size} page(s).`
      : `Hreflang cluster preflight across ${loadedPages.size} page(s) produced ${errorCount} error(s).`;

  const pageDigests = (
    await Promise.all(
      rawPages.map(async (p) => ({
        url: p.url,
        status: p.status,
        headers: p.headers,
        html_sha256: await sha256Hex(p.html),
      })),
    )
  ).sort((a, b) => {
    if (a.url !== b.url) return a.url < b.url ? -1 : 1;
    return a.html_sha256 < b.html_sha256 ? -1 : a.html_sha256 > b.html_sha256 ? 1 : 0;
  });

  return buildReceipt({
    tool: "verify_hreflang_live",
    target: {
      mode: hasUrls ? "live_urls" : "offline_pages",
      pages: pageDigests,
      ...(hasUrls ? { requested_urls: normalizedRequestedUrls } : {}),
    },
    hasPartialFailure,
    summary,
    findings,
    notTested,
    baselineInput: input,
  });
}
