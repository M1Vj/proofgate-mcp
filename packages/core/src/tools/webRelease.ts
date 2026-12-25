import { parseAllMetaAndLinkTags, parseHtmlForms, parseHtmlHead } from "../html.ts";
import { buildReceipt } from "../receipt.ts";
import { safeFetch, validatePublicUrl } from "../ssrf.ts";
import { validateWebReleaseInput } from "../validation.ts";
import {
  FetchLimitError,
  OperationalFetchError,
  SsrfBlockedError,
  type NotTestedItem,
  type ProofGateFinding,
  type ProofGateReceiptV1,
  type ToolExecutionOptions,
  type VerifyWebReleaseInput,
} from "../types.ts";

function rethrowAsOperationalError(error: unknown, context: string): never {
  if (error instanceof SsrfBlockedError || error instanceof OperationalFetchError) {
    throw error;
  }
  if (error instanceof FetchLimitError) {
    if (error.code === "FETCH_TIMEOUT") {
      throw new OperationalFetchError(`${context}: ${error.message}`, 504);
    }
    throw error;
  }
  const message = error instanceof Error ? error.message : String(error);
  throw new OperationalFetchError(`${context}: ${message}`, 502);
}

function normalizeHeaders(input?: Record<string, string> | Headers): Map<string, string> {
  const map = new Map<string, string>();
  if (!input) return map;
  if (input instanceof Headers) {
    input.forEach((value, key) => {
      map.set(key.toLowerCase(), value);
    });
    return map;
  }
  for (const [key, value] of Object.entries(input)) {
    if (typeof value === "string") {
      map.set(key.toLowerCase(), value);
    }
  }
  return map;
}

function normalizeUrlForComparison(raw: string): string {
  try {
    const parsed = new URL(raw.trim());
    parsed.hash = "";
    return parsed.toString();
  } catch {
    return raw.trim();
  }
}

function hasWildcardRootDisallow(content: string): boolean {
  const lines = content.split(/\r\n|[\r\n]/);
  let wildcardGroup = false;
  let hasRules = false;
  let hasDisallowRoot = false;
  let hasAllowRoot = false;

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const directive = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();

    if (directive === "user-agent") {
      // Consecutive agents share rules. Only an agent after a rule starts a new group.
      if (hasRules) wildcardGroup = false;
      hasRules = false;
      if (value === "*") wildcardGroup = true;
    } else if (directive === "disallow" || directive === "allow") {
      hasRules = true;
      if (!wildcardGroup || value !== "/") continue;
      if (directive === "disallow") hasDisallowRoot = true;
      else hasAllowRoot = true;
    }
  }

  return hasDisallowRoot && !hasAllowRoot;
}

export async function verifyWebRelease(
  input: VerifyWebReleaseInput,
  options: ToolExecutionOptions = {},
): Promise<ProofGateReceiptV1> {
  validateWebReleaseInput(input);

  let effectiveUrl = input.url;
  let html = input.html ?? "";
  let statusCode = input.status_code ?? 200;
  let headers = normalizeHeaders(input.headers);
  const findings: ProofGateFinding[] = [];
  const notTested: NotTestedItem[] = [];
  const hasPartialFailure = false;

  if (input.url && input.html === undefined) {
    validatePublicUrl(input.url);
    let fetched;
    try {
      fetched = await safeFetch(input.url, {
        fetchImpl: options.fetchImpl,
        resolveHostIps: options.resolveHostIps,
        headers: { Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8" },
        maxBytes: 2_097_152,
        timeoutMs: 10_000,
        maxRedirects: 3,
      });
    } catch (error) {
      rethrowAsOperationalError(error, `Failed to fetch '${input.url}'`);
    }
    if (fetched.status >= 500) {
      throw new OperationalFetchError(
        `Upstream server error HTTP ${fetched.status} fetching '${input.url}'`,
        502,
      );
    }
    effectiveUrl = fetched.url;
    statusCode = fetched.status;
    headers = normalizeHeaders(fetched.headers);
    html = fetched.bodyText;
  } else if (input.url) {
    // Validate URL syntax if supplied alongside offline HTML
    validatePublicUrl(input.url);
  }

  const pageLocator = effectiveUrl ?? "inline:html";

  // 1. HTTP status check
  if (statusCode < 200 || statusCode >= 400) {
    findings.push({
      id: "HTTP_STATUS_ERROR",
      severity: "error",
      locator: pageLocator,
      message: `Page returned non-success HTTP status ${statusCode}.`,
      remediation: "Ensure the target release URL responds with an HTTP 2xx status code.",
    });
  }

  // 2. X-Robots-Tag header check
  const xRobotsTag = headers.get("x-robots-tag") ?? "";
  if (/\b(?:noindex|none)\b/i.test(xRobotsTag)) {
    findings.push({
      id: "X_ROBOTS_NOINDEX",
      severity: "error",
      locator: `${pageLocator}#header:x-robots-tag`,
      message: `X-Robots-Tag header blocks search indexing ('${xRobotsTag}').`,
      remediation: "Remove 'noindex' or 'none' from the X-Robots-Tag response header before production release.",
    });
  }

  // 3. HTML head / meta robots / canonical checks
  const head = parseHtmlHead(html);
  const fallbackAll = head.headCount > 0 ? head : parseAllMetaAndLinkTags(html);

  for (const meta of fallbackAll.metaTags) {
    const name = (meta.attrs["name"]?.[0] ?? "").trim().toLowerCase();
    const content = (meta.attrs["content"]?.[0] ?? "").trim();
    if ((name === "robots" || name === "googlebot") && /\b(?:noindex|none)\b/i.test(content)) {
      findings.push({
        id: "META_ROBOTS_NOINDEX",
        severity: "error",
        locator: `${pageLocator}#meta:${name}`,
        message: `<meta name="${name}"> contains indexing block directive ('${content}').`,
        remediation: "Remove 'noindex'/'none' from the robots meta tag for pages intended to be indexed.",
      });
    }
  }

  const canonicalLinks = fallbackAll.linkTags.filter((link) => {
    const rels = (link.attrs["rel"] ?? [])
      .flatMap((v) => v.split(/\s+/))
      .map((t) => t.toLowerCase());
    return rels.includes("canonical");
  });

  if (canonicalLinks.length === 0) {
    findings.push({
      id: "CANONICAL_MISSING",
      severity: "error",
      locator: `${pageLocator}#head`,
      message: "No <link rel=\"canonical\"> element was found in the document.",
      remediation: "Add a single self-referencing or authoritative <link rel=\"canonical\" href=\"...\"> inside <head>.",
    });
  } else {
    const hrefs = canonicalLinks
      .map((link) => (link.attrs["href"]?.[0] ?? "").trim())
      .filter(Boolean);
    const uniqueHrefs = [...new Set(hrefs.map(normalizeUrlForComparison))];
    if (hrefs.length === 0) {
      findings.push({
        id: "CANONICAL_MISSING",
        severity: "error",
        locator: `${pageLocator}#link:canonical`,
        message: "Found <link rel=\"canonical\"> without a non-empty href attribute.",
        remediation: "Set an absolute canonical URL in the href attribute.",
      });
    } else if (uniqueHrefs.length > 1) {
      findings.push({
        id: "CANONICAL_MULTIPLE",
        severity: "error",
        locator: `${pageLocator}#link:canonical`,
        message: `Found multiple conflicting canonical URLs: ${uniqueHrefs.join(", ")}.`,
        remediation: "Emit exactly one canonical link tag per page.",
      });
    } else if (input.expected_canonical) {
      const actual = uniqueHrefs[0]!;
      const expected = normalizeUrlForComparison(input.expected_canonical);
      if (actual !== expected) {
        findings.push({
          id: "CANONICAL_MISMATCH",
          severity: "error",
          locator: `${pageLocator}#link:canonical`,
          message: `Canonical href '${hrefs[0]}' does not match expected_canonical '${input.expected_canonical}'.`,
          remediation: `Update <link rel="canonical"> href to '${input.expected_canonical}'.`,
        });
      }
    }
  }

  // 4. Security headers
  if (!headers.get("strict-transport-security")) {
    findings.push({
      id: "HEADER_MISSING_HSTS",
      severity: "warning",
      locator: `${pageLocator}#header:strict-transport-security`,
      message: "Missing Strict-Transport-Security (HSTS) response header.",
      remediation: "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses.",
    });
  }
  if (!headers.get("content-security-policy")) {
    findings.push({
      id: "HEADER_MISSING_CSP",
      severity: "warning",
      locator: `${pageLocator}#header:content-security-policy`,
      message: "Missing Content-Security-Policy (CSP) response header.",
      remediation: "Publish a Content-Security-Policy header restricting script, object, and frame sources.",
    });
  }
  const xcto = headers.get("x-content-type-options");
  if (!xcto) {
    findings.push({
      id: "HEADER_MISSING_X_CONTENT_TYPE_OPTIONS",
      severity: "warning",
      locator: `${pageLocator}#header:x-content-type-options`,
      message: "Missing X-Content-Type-Options response header.",
      remediation: "Add 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.",
    });
  } else if (xcto.trim().toLowerCase() !== "nosniff") {
    findings.push({
      id: "HEADER_INVALID_X_CONTENT_TYPE_OPTIONS",
      severity: "warning",
      locator: `${pageLocator}#header:x-content-type-options`,
      message: `X-Content-Type-Options is '${xcto}' instead of 'nosniff'.`,
      remediation: "Set 'X-Content-Type-Options: nosniff'.",
    });
  }

  // 5. Optional robots.txt check
  let robotsBody: string | undefined = input.robots_txt_content;
  if (input.check_robots_txt) {
    let robotsLocator = "robots.txt";
    let robotsFetched = robotsBody !== undefined;

    if (!robotsFetched && effectiveUrl) {
      const robotsUrl = new URL("/robots.txt", effectiveUrl).toString();
      robotsLocator = robotsUrl;
      try {
        const res = await safeFetch(robotsUrl, {
          fetchImpl: options.fetchImpl,
          resolveHostIps: options.resolveHostIps,
          maxBytes: 524_288,
          timeoutMs: 8_000,
          maxRedirects: 3,
        });
        if (res.status >= 500) {
          throw new OperationalFetchError(
            `Upstream server error HTTP ${res.status} fetching '${robotsUrl}'`,
            502,
          );
        }
        if (res.status >= 200 && res.status < 300) {
          robotsBody = res.bodyText;
          robotsFetched = true;
        } else {
          findings.push({
            id: "ROBOTS_TXT_MISSING",
            severity: "warning",
            locator: robotsUrl,
            message: `GET ${robotsUrl} returned HTTP ${res.status}.`,
            remediation: "Serve a valid /robots.txt file returning HTTP 200.",
          });
        }
      } catch (error) {
        rethrowAsOperationalError(error, `Failed to fetch '${robotsUrl}'`);
      }
    } else if (!robotsFetched) {
      notTested.push({
        item: "robots.txt check",
        reason: "check_robots_txt was requested without a live url or robots_txt_content.",
      });
    }

    if (robotsBody !== undefined && hasWildcardRootDisallow(robotsBody)) {
      findings.push({
        id: "ROBOTS_TXT_DISALLOW_ALL",
        severity: "error",
        locator: robotsLocator,
        message: "robots.txt specifies 'Disallow: /' for 'User-agent: *' without an equal 'Allow: /'. More specific paths or named crawler groups may differ.",
        remediation: "Remove the wildcard 'Disallow: /' rule if crawlers should have access to the root.",
      });
    }
  } else {
    notTested.push({
      item: "robots.txt",
      reason: "check_robots_txt was not enabled.",
    });
  }

  // 6. Optional llms.txt check
  let llmsBody: string | undefined = input.llms_txt_content;
  if (input.check_llms_txt) {
    if (llmsBody !== undefined) {
      if (llmsBody.trim().length === 0) {
        findings.push({
          id: "LLMS_TXT_MISSING",
          severity: "warning",
          locator: "llms.txt",
          message: "Supplied llms.txt content is empty.",
          remediation: "Populate /llms.txt with a concise Markdown index of canonical documentation.",
        });
      }
    } else if (effectiveUrl) {
      const llmsUrl = new URL("/llms.txt", effectiveUrl).toString();
      try {
        const res = await safeFetch(llmsUrl, {
          fetchImpl: options.fetchImpl,
          resolveHostIps: options.resolveHostIps,
          maxBytes: 524_288,
          timeoutMs: 8_000,
          maxRedirects: 3,
        });
        if (res.status >= 500) {
          throw new OperationalFetchError(
            `Upstream server error HTTP ${res.status} fetching '${llmsUrl}'`,
            502,
          );
        }
        llmsBody = res.bodyText;
        if (res.status < 200 || res.status >= 300 || res.bodyText.trim().length === 0) {
          findings.push({
            id: "LLMS_TXT_MISSING",
            severity: "warning",
            locator: llmsUrl,
            message: `GET ${llmsUrl} returned HTTP ${res.status} or empty content.`,
            remediation: "Publish a non-empty /llms.txt endpoint returning HTTP 200.",
          });
        }
      } catch (error) {
        rethrowAsOperationalError(error, `Failed to fetch '${llmsUrl}'`);
      }
    } else {
      notTested.push({
        item: "llms.txt check",
        reason: "check_llms_txt was requested without a live url or llms_txt_content.",
      });
    }
  } else {
    notTested.push({
      item: "llms.txt",
      reason: "check_llms_txt was not enabled.",
    });
  }

  // 7. Optional form_contract check
  if (input.form_contract) {
    const spec = input.form_contract;
    const forms = parseHtmlForms(html);
    const targetForm = spec.form_id
      ? forms.find((form) => form.id === spec.form_id)
      : forms[0];

    const formLocator = spec.form_id ? `${pageLocator}#form:${spec.form_id}` : `${pageLocator}#form`;
    if (!targetForm) {
      findings.push({
        id: spec.form_id ? `FORM_MISSING:${spec.form_id}` : "FORM_MISSING",
        severity: "error",
        locator: formLocator,
        message: spec.form_id
          ? `Expected <form id="${spec.form_id}"> was not found in rendered HTML.`
          : "Expected <form> element was not found in rendered HTML.",
        remediation: "Restore the expected form element and its identifier in the rendered markup.",
      });
    } else {
      if (spec.action !== undefined) {
        const actualAction = (targetForm.action ?? "").trim();
        if (actualAction !== spec.action.trim()) {
          findings.push({
            id: "FORM_ACTION_MISMATCH",
            severity: "error",
            locator: formLocator,
            message: `Form action '${actualAction}' does not match expected '${spec.action}'.`,
            remediation: `Update form action attribute to '${spec.action}'.`,
          });
        }
      }

      if (spec.method !== undefined) {
        const actualMethod = (targetForm.method ?? "GET").trim().toUpperCase();
        const expectedMethod = spec.method.trim().toUpperCase();
        if (actualMethod !== expectedMethod) {
          findings.push({
            id: "FORM_METHOD_MISMATCH",
            severity: "error",
            locator: formLocator,
            message: `Form method '${actualMethod}' does not match expected '${expectedMethod}'.`,
            remediation: `Set form method attribute to '${expectedMethod}'.`,
          });
        }
      }

      if (Array.isArray(spec.required_inputs)) {
        const controlNames = new Set(targetForm.controls.map((c) => c.name));
        for (const fieldName of spec.required_inputs) {
          if (!controlNames.has(fieldName)) {
            findings.push({
              id: `FORM_INPUT_MISSING:${fieldName}`,
              severity: "error",
              locator: `${formLocator}:input:${fieldName}`,
              message: `Required form input '${fieldName}' was not found inside the target form.`,
              remediation: `Add a named control (input/textarea/select) with name="${fieldName}" inside the form.`,
            });
          }
        }
      }
    }
  } else {
    notTested.push({
      item: "HTML form contract",
      reason: "No form_contract specification was supplied.",
    });
  }

  notTested.push(
    {
      item: "Client-side JavaScript execution and hydrated DOM",
      reason: "Inspects static HTTP response HTML without executing browser JavaScript.",
    },
    {
      item: "Live form submission, CSRF, TLS certificate chain, and search indexing",
      reason: "Read-only HTTP preflight does not submit forms, inspect TLS certificates, or query Search Console.",
    },
  );

  const errorCount = findings.filter((f) => f.severity === "error").length;
  const warningCount = findings.filter((f) => f.severity === "warning").length;
  const summary =
    errorCount === 0 && !hasPartialFailure
      ? `Web release preflight passed for '${pageLocator}' (${warningCount} warning(s)).`
      : `Web release preflight for '${pageLocator}' produced ${errorCount} error(s) and ${warningCount} warning(s).`;

  const sortedNormalizedHeaders = Object.fromEntries(
    [...headers.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  );

  return buildReceipt({
    tool: "verify_web_release",
    target: {
      url: effectiveUrl ?? null,
      status_code: statusCode,
      headers: sortedNormalizedHeaders,
      html,
      expected_canonical: input.expected_canonical ?? null,
      form_contract: input.form_contract ?? null,
      robots_txt: robotsBody ?? null,
      llms_txt: llmsBody ?? null,
    },
    hasPartialFailure,
    summary,
    findings,
    notTested,
    baselineInput: input,
  });
}
