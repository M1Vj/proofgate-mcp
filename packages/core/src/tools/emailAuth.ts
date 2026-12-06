import { buildReceipt } from "../receipt.ts";
import { safeFetch, validatePublicUrl } from "../ssrf.ts";
import { validateEmailAuthInput } from "../validation.ts";
import {
  FetchLimitError,
  OperationalFetchError,
  SsrfBlockedError,
  type FetchLike,
  type NotTestedItem,
  type ProofGateFinding,
  type ProofGateReceiptV1,
  type ResolveHostIpsFn,
  type ToolExecutionOptions,
  type VerifyEmailAuthInput,
} from "../types.ts";

const DEFAULT_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";
const MAX_SPF_DNS_LOOKUPS = 10;
const HARD_SPF_RECURSION_CAP = 30;

interface DohAnswer {
  type?: number;
  data?: string;
}

interface DohResponse {
  Status?: number;
  Answer?: DohAnswer[];
}

function unquoteTxtRecord(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.includes('"')) {
    return trimmed;
  }
  const chunks: string[] = [];
  let i = 0;
  while (i < trimmed.length) {
    if (trimmed[i] === '"') {
      i++;
      let chunk = "";
      while (i < trimmed.length && trimmed[i] !== '"') {
        if (trimmed[i] === "\\" && i + 1 < trimmed.length) {
          chunk += trimmed[i + 1];
          i += 2;
        } else {
          chunk += trimmed[i];
          i++;
        }
      }
      chunks.push(chunk);
      if (i < trimmed.length && trimmed[i] === '"') i++;
    } else {
      i++;
    }
  }
  return chunks.length > 0 ? chunks.join("") : trimmed;
}

async function queryDohTxt(
  name: string,
  dohEndpoint: string,
  fetchImpl?: FetchLike,
  resolveHostIps?: ResolveHostIpsFn,
): Promise<{ records: string[]; error?: string }> {
  const url = new URL(dohEndpoint);
  url.searchParams.set("name", name);
  url.searchParams.set("type", "TXT");

  try {
    const res = await safeFetch(url.toString(), {
      fetchImpl,
      resolveHostIps,
      headers: { Accept: "application/dns-json" },
      maxBytes: 262_144,
      timeoutMs: 8_000,
      maxRedirects: 2,
    });
    if (res.status < 200 || res.status >= 300) {
      throw new OperationalFetchError(`DoH returned HTTP ${res.status} for ${name}`, 502);
    }
    let parsed: DohResponse;
    try {
      parsed = JSON.parse(res.bodyText) as DohResponse;
    } catch {
      throw new OperationalFetchError(`DoH returned malformed JSON for ${name}`, 502);
    }
    // Status 3 = NXDOMAIN (valid empty response), 0 = NOERROR
    if (parsed.Status !== undefined && parsed.Status !== 0 && parsed.Status !== 3) {
      throw new OperationalFetchError(`DoH DNS RCODE ${parsed.Status} for ${name}`, 502);
    }
    const answers = Array.isArray(parsed.Answer) ? parsed.Answer : [];
    const records = answers
      .filter((ans) => ans.type === 16 && typeof ans.data === "string")
      .map((ans) => unquoteTxtRecord(ans.data!));
    return { records };
  } catch (error) {
    if (error instanceof SsrfBlockedError || error instanceof OperationalFetchError) {
      throw error;
    }
    if (error instanceof FetchLimitError) {
      if (error.code === "FETCH_TIMEOUT") {
        throw new OperationalFetchError(`DoH lookup timed out for ${name}: ${error.message}`, 504);
      }
      throw new OperationalFetchError(`DoH lookup failed for ${name}: ${error.message}`, 502);
    }
    const message = error instanceof Error ? error.message : String(error);
    throw new OperationalFetchError(`DoH lookup failed for ${name}: ${message}`, 502);
  }
}

function filterSpfRecords(txtRecords: readonly string[]): string[] {
  return txtRecords.filter((record) => /^v=spf1(?:\s|$)/i.test(record.trim()));
}

function filterDmarcRecords(txtRecords: readonly string[]): string[] {
  return txtRecords.filter((record) => /^v=dmarc1(?:\s*;|\s|$)/i.test(record.trim()));
}

interface SpfWalkContext {
  lookupCount: number;
  cycles: Set<string>;
  nestedMultipleRecords: Map<string, number>;
  missingRecordIncludes: Set<string>;
  unresolvedIncludes: string[];
  resolveTxt: (domain: string) => Promise<{ records: string[]; error?: string }>;
}

async function walkSpfLookups(
  domain: string,
  spfRecord: string,
  ctx: SpfWalkContext,
  ancestry: ReadonlySet<string>,
): Promise<void> {
  const normalizedDomain = domain.toLowerCase();
  const branchAncestry = new Set(ancestry);
  branchAncestry.add(normalizedDomain);

  const traverseTarget = async (target: string): Promise<void> => {
    if (!target) return;
    if (branchAncestry.has(target)) {
      ctx.cycles.add(`${normalizedDomain}->${target}`);
      return;
    }
    if (ctx.lookupCount > HARD_SPF_RECURSION_CAP) {
      return;
    }
    const { records, error } = await ctx.resolveTxt(target);
    if (error) {
      ctx.unresolvedIncludes.push(`${target} (${error})`);
      return;
    }
    const childSpf = filterSpfRecords(records);
    if (childSpf.length === 1 && childSpf[0]) {
      await walkSpfLookups(target, childSpf[0], ctx, branchAncestry);
    } else if (childSpf.length > 1) {
      ctx.nestedMultipleRecords.set(target, childSpf.length);
    } else {
      ctx.missingRecordIncludes.add(target);
    }
  };

  const tokens = spfRecord.trim().split(/\s+/).slice(1);
  for (const rawToken of tokens) {
    if (ctx.lookupCount >= HARD_SPF_RECURSION_CAP) {
      return;
    }

    const token = rawToken.toLowerCase();
    // Strip optional qualifier (+, -, ~, ?)
    const stripped = /^[+\-~?]/.test(token) ? token.slice(1) : token;

    if (stripped.startsWith("include:")) {
      ctx.lookupCount += 1;
      const target = stripped.slice("include:".length).replace(/\.$/, "");
      await traverseTarget(target);
    } else if (stripped.startsWith("redirect=")) {
      ctx.lookupCount += 1;
      const target = stripped.slice("redirect=".length).replace(/\.$/, "");
      await traverseTarget(target);
    } else if (
      stripped === "a" ||
      stripped.startsWith("a:") ||
      stripped.startsWith("a/") ||
      stripped === "mx" ||
      stripped.startsWith("mx:") ||
      stripped.startsWith("mx/") ||
      stripped === "ptr" ||
      stripped.startsWith("ptr:") ||
      stripped.startsWith("exists:")
    ) {
      ctx.lookupCount += 1;
    }
  }
}

export async function verifyEmailAuth(
  input: VerifyEmailAuthInput,
  options: ToolExecutionOptions = {},
): Promise<ProofGateReceiptV1> {
  validateEmailAuthInput(input);

  const domain = input.domain.trim().replace(/\.$/, "").toLowerCase();
  const dkimSelectors = Array.isArray(input.dkim_selectors)
    ? input.dkim_selectors.map((s) => s.trim()).filter(Boolean)
    : [];

  const isOffline = input.snapshot !== undefined;
  const dohEndpoint = input.doh_endpoint ?? DEFAULT_DOH_ENDPOINT;
  if (!isOffline) {
    validatePublicUrl(dohEndpoint);
  }

  const findings: ProofGateFinding[] = [];
  const notTested: NotTestedItem[] = [];
  let hasPartialFailure = false;

  const resolveTxt = async (qname: string): Promise<{ records: string[]; error?: string }> => {
    if (isOffline) {
      const snap = input.snapshot!;
      const lower = qname.toLowerCase();
      if (lower === domain) {
        return { records: snap.spf ?? [] };
      }
      if (lower === `_dmarc.${domain}`) {
        return { records: snap.dmarc ?? [] };
      }
      const dkimSuffix = `._domainkey.${domain}`;
      if (lower.endsWith(dkimSuffix)) {
        const selector = lower.slice(0, lower.length - dkimSuffix.length);
        const exact = snap.dkim?.[selector];
        if (exact) return { records: exact };
        // Case-insensitive match fallback in snapshot
        if (snap.dkim) {
          for (const [key, val] of Object.entries(snap.dkim)) {
            if (key.toLowerCase() === selector) return { records: val };
          }
        }
        return { records: [] };
      }
      if (snap.spf_includes) {
        for (const [key, val] of Object.entries(snap.spf_includes)) {
          if (key.toLowerCase().replace(/\.$/, "") === lower) {
            return { records: val };
          }
        }
      }
      return { records: [], error: "not included in offline snapshot.spf_includes" };
    }
    return queryDohTxt(qname, dohEndpoint, options.fetchImpl, options.resolveHostIps);
  };

  // 1. SPF checks
  const rootTxtRes = await resolveTxt(domain);
  if (rootTxtRes.error && !isOffline) {
    hasPartialFailure = true;
    notTested.push({
      item: `SPF live lookup (${domain})`,
      reason: rootTxtRes.error,
    });
  } else {
    const spfRecords = filterSpfRecords(rootTxtRes.records);
    if (spfRecords.length === 0) {
      findings.push({
        id: "SPF_MISSING",
        severity: "error",
        locator: `dns:TXT:${domain}`,
        message: `No v=spf1 TXT record found for '${domain}'.`,
        remediation: `Publish a single v=spf1 TXT record at '${domain}' authorizing legitimate senders and ending with '~all' or '-all'.`,
      });
    } else if (spfRecords.length > 1) {
      findings.push({
        id: "SPF_MULTIPLE_RECORDS",
        severity: "error",
        locator: `dns:TXT:${domain}`,
        message: `Found ${spfRecords.length} v=spf1 TXT records for '${domain}'; RFC 7208 requires at most one.`,
        remediation: "Merge all SPF mechanisms into a single v=spf1 TXT record.",
      });
    } else {
      const spfRecord = spfRecords[0]!;
      const terms = spfRecord.trim().toLowerCase().split(/\s+/).slice(1);
      if (terms.some((t) => t === "+all" || t === "all")) {
        findings.push({
          id: "SPF_PERMISSIVE_ALL",
          severity: "error",
          locator: `dns:TXT:${domain}`,
          message: `SPF record for '${domain}' uses '+all' (or bare 'all'), authorizing every IP on the internet to spoof this domain.`,
          remediation: "Replace '+all' with '-all' (hard fail) or '~all' (soft fail) after reconciling legitimate senders.",
        });
      } else if (terms.some((t) => t === "?all")) {
        findings.push({
          id: "SPF_NEUTRAL_ALL",
          severity: "warning",
          locator: `dns:TXT:${domain}`,
          message: `SPF record for '${domain}' ends with '?all' (neutral), providing no spoofing protection.`,
          remediation: "Tighten '?all' to '~all' or '-all' once all sending sources are verified.",
        });
      }

      const walkCtx: SpfWalkContext = {
        lookupCount: 0,
        cycles: new Set<string>(),
        nestedMultipleRecords: new Map<string, number>(),
        missingRecordIncludes: new Set<string>(),
        unresolvedIncludes: [],
        resolveTxt,
      };
      await walkSpfLookups(domain, spfRecord, walkCtx, new Set<string>());

      for (const cycle of [...walkCtx.cycles].sort()) {
        findings.push({
          id: `SPF_INCLUDE_CYCLE:${cycle}`,
          severity: "error",
          locator: `dns:TXT:${domain}`,
          message: `Circular SPF include/redirect detected: ${cycle}.`,
          remediation: "Remove the recursive include or redirect loop to avoid RFC 7208 PermError.",
        });
      }

      for (const [nestedTarget, count] of [...walkCtx.nestedMultipleRecords.entries()].sort(([a], [b]) =>
        a < b ? -1 : a > b ? 1 : 0,
      )) {
        findings.push({
          id: `SPF_NESTED_MULTIPLE_RECORDS:${nestedTarget}`,
          severity: "error",
          locator: `dns:TXT:${nestedTarget}`,
          message: `Nested SPF include/redirect target '${nestedTarget}' publishes ${count} v=spf1 TXT records; RFC 7208 requires at most one.`,
          remediation: `Merge or remove duplicate v=spf1 TXT records at '${nestedTarget}'.`,
        });
      }

      for (const missingTarget of [...walkCtx.missingRecordIncludes].sort()) {
        findings.push({
          id: `SPF_INCLUDE_UNRESOLVED:${missingTarget}`,
          severity: "error",
          locator: `dns:TXT:${missingTarget}`,
          message: `Nested SPF include/redirect target '${missingTarget}' returned no v=spf1 TXT record (NXDOMAIN or empty).`,
          remediation: `Verify '${missingTarget}' publishes a valid v=spf1 TXT record or remove the broken include/redirect.`,
        });
      }

      if (walkCtx.lookupCount > MAX_SPF_DNS_LOOKUPS) {
        findings.push({
          id: "SPF_LOOKUP_LIMIT_EXCEEDED",
          severity: "error",
          locator: `dns:TXT:${domain}`,
          message: `SPF evaluation requires ${walkCtx.lookupCount} DNS lookups, exceeding the RFC 7208 maximum of ${MAX_SPF_DNS_LOOKUPS}.`,
          remediation: "Consolidate or flatten SPF includes/mechanisms so total DNS-querying mechanisms stay at or below 10.",
        });
      }

      if (walkCtx.unresolvedIncludes.length > 0) {
        hasPartialFailure = true;
        notTested.push({
          item: "Unresolved nested SPF includes",
          reason: `Could not traverse nested includes: ${walkCtx.unresolvedIncludes.join("; ")}.`,
        });
      }
    }
  }

  // 2. DMARC checks
  const dmarcQname = `_dmarc.${domain}`;
  const dmarcTxtRes = await resolveTxt(dmarcQname);
  if (dmarcTxtRes.error && !isOffline) {
    hasPartialFailure = true;
    notTested.push({
      item: `DMARC live lookup (${dmarcQname})`,
      reason: dmarcTxtRes.error,
    });
  } else {
    const dmarcRecords = filterDmarcRecords(dmarcTxtRes.records);
    if (dmarcRecords.length === 0) {
      findings.push({
        id: "DMARC_MISSING",
        severity: "error",
        locator: `dns:TXT:${dmarcQname}`,
        message: `No v=DMARC1 TXT record found at '${dmarcQname}'.`,
        remediation: `Publish a TXT record at '${dmarcQname}' such as 'v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}'.`,
      });
    } else if (dmarcRecords.length > 1) {
      findings.push({
        id: "DMARC_MULTIPLE_RECORDS",
        severity: "error",
        locator: `dns:TXT:${dmarcQname}`,
        message: `Found ${dmarcRecords.length} v=DMARC1 TXT records at '${dmarcQname}'; RFC 7489 requires exactly one.`,
        remediation: "Remove duplicate DMARC TXT records so only one authoritative policy exists.",
      });
    } else {
      const tags = dmarcRecords[0]!
        .split(";")
        .map((t) => t.trim())
        .filter(Boolean);
      const tagMap = new Map<string, string[]>();
      for (const tag of tags) {
        const eq = tag.indexOf("=");
        if (eq === -1) continue;
        const key = tag.slice(0, eq).trim().toLowerCase();
        const val = tag.slice(eq + 1).trim();
        const list = tagMap.get(key);
        if (list) list.push(val);
        else tagMap.set(key, [val]);
      }

      const pValues = tagMap.get("p") ?? [];
      const policy = pValues.length === 1 ? pValues[0]!.toLowerCase() : null;
      if (!policy || !["none", "quarantine", "reject"].includes(policy)) {
        findings.push({
          id: "DMARC_INVALID_POLICY",
          severity: "error",
          locator: `dns:TXT:${dmarcQname}`,
          message: `DMARC record at '${dmarcQname}' is missing a valid unique 'p=' policy (none, quarantine, or reject).`,
          remediation: "Specify a valid 'p=none', 'p=quarantine', or 'p=reject' tag in the DMARC TXT record.",
        });
      } else if (policy === "none") {
        findings.push({
          id: "DMARC_POLICY_NONE",
          severity: "warning",
          locator: `dns:TXT:${dmarcQname}`,
          message: `DMARC policy at '${dmarcQname}' is 'p=none' (monitoring only; spoofed mail is not quarantined or rejected).`,
          remediation: "Review aggregate reports and graduate policy to 'p=quarantine' or 'p=reject'.",
        });
      }

      const ruaValues = tagMap.get("rua") ?? [];
      if (ruaValues.length === 0 || !ruaValues[0]) {
        findings.push({
          id: "DMARC_MISSING_RUA",
          severity: "warning",
          locator: `dns:TXT:${dmarcQname}`,
          message: `DMARC record at '${dmarcQname}' omits an 'rua=' aggregate reporting URI.`,
          remediation: `Add 'rua=mailto:dmarc@${domain}' (or a monitoring mailbox) to receive aggregate authentication reports.`,
        });
      }
    }
  }

  // 3. Explicit DKIM selectors
  for (const selector of dkimSelectors) {
    const dkimQname = `${selector}._domainkey.${domain}`;
    const dkimRes = await resolveTxt(dkimQname);
    if (dkimRes.error && !isOffline) {
      hasPartialFailure = true;
      notTested.push({
        item: `DKIM live lookup (${dkimQname})`,
        reason: dkimRes.error,
      });
      continue;
    }
    if (dkimRes.records.length === 0) {
      findings.push({
        id: `DKIM_SELECTOR_MISSING:${selector}`,
        severity: "error",
        locator: `dns:TXT:${dkimQname}`,
        message: `No TXT record found for DKIM selector '${selector}' at '${dkimQname}'.`,
        remediation: `Publish the provider's DKIM public key TXT record at '${dkimQname}' or remove the retired selector from configuration.`,
      });
    } else {
      const joined = dkimRes.records.join(" ");
      const pMatch = /(?:^|;\s*)p=([^;\s]*)/i.exec(joined);
      if (!pMatch) {
        findings.push({
          id: `DKIM_RECORD_INVALID:${selector}`,
          severity: "error",
          locator: `dns:TXT:${dkimQname}`,
          message: `DKIM record at '${dkimQname}' does not contain a 'p=' public key tag.`,
          remediation: `Verify the DKIM TXT value at '${dkimQname}' includes 'v=DKIM1; p=<base64-pubkey>'.`,
        });
      } else if (pMatch[1] === "") {
        findings.push({
          id: `DKIM_KEY_REVOKED:${selector}`,
          severity: "warning",
          locator: `dns:TXT:${dkimQname}`,
          message: `DKIM selector '${selector}' has an empty 'p=' tag, indicating an explicitly revoked key.`,
          remediation: "Confirm this selector is intentionally retired and active mail signs with another selector.",
        });
      }
    }
  }

  // Explicit not_tested boundaries
  notTested.push(
    {
      item: "Unchecked DKIM selectors",
      reason:
        dkimSelectors.length > 0
          ? `DKIM selectors cannot be enumerated from DNS; only explicitly supplied selector(s) [${dkimSelectors.join(", ")}] were checked.`
          : "No dkim_selectors were supplied; DKIM selectors cannot be enumerated from DNS and were not checked.",
    },
    {
      item: "Live SMTP message signing, SPF/DKIM alignment, and inbox placement",
      reason: "DNS TXT inspection cannot prove runtime SMTP signature validity, header alignment, TLS in transit, or inbox placement.",
    },
  );

  const errorCount = findings.filter((f) => f.severity === "error").length;
  const warningCount = findings.filter((f) => f.severity === "warning").length;
  const modeLabel = isOffline ? "offline snapshot" : "live DoH";
  const summary =
    errorCount === 0 && !hasPartialFailure
      ? `Email auth preflight (${modeLabel}) passed for '${domain}' (${warningCount} warning(s)).`
      : `Email auth preflight (${modeLabel}) for '${domain}' produced ${errorCount} error(s) and ${warningCount} warning(s).`;

  return buildReceipt({
    tool: "verify_email_auth",
    target: {
      domain,
      mode: isOffline ? "snapshot" : "live_doh",
      dkim_selectors: dkimSelectors,
      ...(isOffline ? { snapshot: input.snapshot } : { doh_endpoint: dohEndpoint }),
    },
    hasPartialFailure,
    summary,
    findings,
    notTested,
    baselineInput: input,
  });
}
