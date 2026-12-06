import {
  FetchLimitError,
  SsrfBlockedError,
  type FetchLike,
  type ResolveHostIpsFn,
} from "./types.ts";

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const BLOCKED_HOST_SUFFIXES = [
  ".local",
  ".internal",
  ".localhost",
  ".home.arpa",
  ".localdomain",
];
const BLOCKED_EXACT_HOSTS = new Set([
  "localhost",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
]);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function isBlockedIpv4Int(ip: number): boolean {
  const octet1 = (ip >>> 24) & 0xff;
  const octet2 = (ip >>> 16) & 0xff;
  const octet3 = (ip >>> 8) & 0xff;

  if (octet1 === 0) return true; // 0.0.0.0/8
  if (octet1 === 10) return true; // 10.0.0.0/8
  if (octet1 === 100 && octet2 >= 64 && octet2 <= 127) return true; // 100.64.0.0/10 CGNAT
  if (octet1 === 127) return true; // 127.0.0.0/8 loopback
  if (octet1 === 169 && octet2 === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (octet1 === 172 && octet2 >= 16 && octet2 <= 31) return true; // 172.16.0.0/12
  if (octet1 === 192 && octet2 === 0 && octet3 === 0) return true; // 192.0.0.0/24
  if (octet1 === 192 && octet2 === 0 && octet3 === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (octet1 === 192 && octet2 === 168) return true; // 192.168.0.0/16
  if (octet1 === 198 && (octet2 === 18 || octet2 === 19)) return true; // 198.18.0.0/15
  if (octet1 === 198 && octet2 === 51 && octet3 === 100) return true; // 198.51.100.0/24
  if (octet1 === 203 && octet2 === 0 && octet3 === 113) return true; // 203.0.113.0/24
  if (octet1 >= 224) return true; // multicast (224/4) & reserved/broadcast (240/4)
  return false;
}

function parseIpv4Dotted(host: string): number | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) {
      return null;
    }
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    result = ((result << 8) | num) >>> 0;
  }
  return result;
}

function looksLikeObfuscatedNumericIp(rawHost: string): boolean {
  const host = rawHost.toLowerCase().replace(/\.$/, "");
  if (!host || host.startsWith("[")) return false;
  // Pure decimal integer, hex (0x...), octal (0177...), or short-form dotted numeric (e.g. 127.1, 0x7f.0.0.1)
  const parts = host.split(".");
  if (parts.length >= 1 && parts.length <= 4) {
    const allNumericLike = parts.every(
      (part) =>
        /^0x[0-9a-f]+$/.test(part) ||
        /^0[0-7]+$/.test(part) ||
        /^\d+$/.test(part),
    );
    if (allNumericLike) {
      // Standard 4-part strict decimal IPv4 is handled by parseIpv4Dotted.
      const isStrictDottedQuad =
        parts.length === 4 && parts.every((part) => /^(?:0|[1-9]\d{0,2})$/.test(part));
      if (!isStrictDottedQuad) {
        return true;
      }
    }
  }
  return false;
}

function parseIpv6Groups(raw: string): number[] | null {
  const host = raw.startsWith("[") && raw.endsWith("]") ? raw.slice(1, -1) : raw;
  if (!host.includes(":")) return null;
  if (host.includes("%")) return null; // Reject zone IDs

  // Handle embedded IPv4 tail (e.g. ::ffff:127.0.0.1)
  let normalized = host.toLowerCase();
  const lastColon = normalized.lastIndexOf(":");
  const tail = normalized.slice(lastColon + 1);
  if (tail.includes(".")) {
    const ipv4 = parseIpv4Dotted(tail);
    if (ipv4 === null) return null;
    const high = ((ipv4 >>> 16) & 0xffff).toString(16);
    const low = (ipv4 & 0xffff).toString(16);
    normalized = `${normalized.slice(0, lastColon)}:${high}:${low}`;
  }

  const doubleColonParts = normalized.split("::");
  if (doubleColonParts.length > 2) return null;

  const left = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
  const right =
    doubleColonParts.length === 2 && doubleColonParts[1]
      ? doubleColonParts[1].split(":")
      : [];

  let groupsStr: string[];
  if (doubleColonParts.length === 1) {
    if (left.length !== 8) return null;
    groupsStr = left;
  } else {
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groupsStr = [...left, ...Array<string>(missing).fill("0"), ...right];
  }

  const groups: number[] = [];
  for (const part of groupsStr) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    groups.push(Number.parseInt(part, 16));
  }
  return groups;
}

function isBlockedIpv6(groups: number[]): boolean {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];

  // ::/128 (unspecified) or ::1/128 (loopback)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && (g7 === 0 || g7 === 1)) {
    return true;
  }
  // fc00::/7 (Unique Local Address)
  if ((g0 & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-Local)
  if ((g0 & 0xffc0) === 0xfe80) return true;
  // fec0::/10 (Site-Local deprecated)
  if ((g0 & 0xffc0) === 0xfec0) return true;
  // ff00::/8 (Multicast)
  if ((g0 & 0xff00) === 0xff00) return true;
  // ::ffff:0:0/96 (IPv4-mapped) and ::/96 (IPv4-compatible)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && (g5 === 0xffff || g5 === 0)) {
    return true;
  }
  // 64:ff9b::/96 (NAT64 well-known prefix)
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    const embedded = ((g6 << 16) | g7) >>> 0;
    if (isBlockedIpv4Int(embedded)) return true;
  }
  // 2002::/16 (6to4)
  if (g0 === 0x2002) {
    const embedded = ((g1 << 16) | g2) >>> 0;
    if (isBlockedIpv4Int(embedded)) return true;
  }
  // 2001:db8::/32 (Documentation)
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  // 100::/64 (Discard-Only)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  return false;
}

function extractRawAuthorityHost(rawUrl: string): string | null {
  const match = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(rawUrl);
  if (!match || !match[1]) return null;
  let authority = match[1];
  const atIndex = authority.lastIndexOf("@");
  if (atIndex !== -1) {
    authority = authority.slice(atIndex + 1);
  }
  if (authority.startsWith("[")) {
    const closing = authority.indexOf("]");
    if (closing === -1) return null;
    return authority.slice(0, closing + 1);
  }
  const colonIndex = authority.indexOf(":");
  return colonIndex === -1 ? authority : authority.slice(0, colonIndex);
}

export function validatePublicUrl(rawUrl: string): URL {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    throw new SsrfBlockedError("URL must be a non-empty string");
  }
  for (let i = 0; i < rawUrl.length; i++) {
    const code = rawUrl.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      throw new SsrfBlockedError("URL contains whitespace or control characters");
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SsrfBlockedError(`Malformed URL: ${rawUrl}`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfBlockedError(`Blocked URL scheme: ${parsed.protocol}`);
  }

  if (parsed.username !== "" || parsed.password !== "") {
    throw new SsrfBlockedError("Credentials in URL are not allowed");
  }

  const rawHost = extractRawAuthorityHost(rawUrl);
  if (!rawHost) {
    throw new SsrfBlockedError("URL is missing a valid host");
  }
  if (rawHost.includes("%")) {
    throw new SsrfBlockedError("Percent-encoded hostnames are not allowed");
  }
  if (looksLikeObfuscatedNumericIp(rawHost)) {
    throw new SsrfBlockedError(`Blocked obfuscated numeric IP host: ${rawHost}`);
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    throw new SsrfBlockedError("URL hostname is empty");
  }

  // IPv6 check (WHATWG URL keeps brackets on IPv6 hostname)
  if (hostname.startsWith("[") || hostname.includes(":")) {
    const groups = parseIpv6Groups(hostname);
    if (!groups) {
      throw new SsrfBlockedError(`Malformed IPv6 host: ${hostname}`);
    }
    if (isBlockedIpv6(groups)) {
      throw new SsrfBlockedError(`Blocked non-public IPv6 address: ${hostname}`);
    }
    return parsed;
  }

  const hostNoTrailingDot = hostname.endsWith(".") ? hostname.slice(0, -1) : hostname;
  if (!hostNoTrailingDot) {
    throw new SsrfBlockedError("URL hostname is empty");
  }

  if (BLOCKED_EXACT_HOSTS.has(hostNoTrailingDot)) {
    throw new SsrfBlockedError(`Blocked internal hostname: ${hostNoTrailingDot}`);
  }
  for (const suffix of BLOCKED_HOST_SUFFIXES) {
    if (hostNoTrailingDot.endsWith(suffix)) {
      throw new SsrfBlockedError(`Blocked internal domain suffix: ${hostNoTrailingDot}`);
    }
  }

  // IPv4 check
  const ipv4 = parseIpv4Dotted(hostNoTrailingDot);
  if (ipv4 !== null) {
    if (isBlockedIpv4Int(ipv4)) {
      throw new SsrfBlockedError(`Blocked non-public IPv4 address: ${hostNoTrailingDot}`);
    }
    return parsed;
  }

  // Reject any remaining numeric-only hostname
  if (/^[0-9.]+$/.test(hostNoTrailingDot)) {
    throw new SsrfBlockedError(`Blocked numeric host: ${hostNoTrailingDot}`);
  }

  // Validate DNS hostname labels and require at least one dot (blocks single-label internal hosts)
  if (hostNoTrailingDot.length > 253 || !hostNoTrailingDot.includes(".")) {
    throw new SsrfBlockedError(`Blocked non-FQDN hostname: ${hostNoTrailingDot}`);
  }
  const labels = hostNoTrailingDot.split(".");
  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) {
      throw new SsrfBlockedError(`Invalid DNS hostname label in: ${hostNoTrailingDot}`);
    }
  }

  return parsed;
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  if (typeof rawIp !== "string") {
    return true;
  }
  const ip = rawIp.trim();
  if (!ip) {
    return true;
  }
  if (ip.includes(":")) {
    const groups = parseIpv6Groups(ip);
    return !groups || isBlockedIpv6(groups);
  }
  const ipv4 = parseIpv4Dotted(ip);
  return ipv4 === null || isBlockedIpv4Int(ipv4);
}

export function assertSafeUrl(rawUrl: string): URL {
  return validatePublicUrl(rawUrl);
}

export interface SafeFetchOptions {
  fetchImpl?: FetchLike;
  resolveHostIps?: ResolveHostIpsFn;
  method?: string;
  headers?: Record<string, string>;
  maxBytes?: number;
  timeoutMs?: number;
  maxRedirects?: number;
}

export interface SafeFetchResult {
  url: string;
  status: number;
  headers: Headers;
  bodyBytes: Uint8Array;
  bodyText: string;
  redirectCount: number;
}

async function validateResolvedHostIps(
  url: URL,
  deadlineMs: number,
  timeoutMs: number,
  resolveHostIps?: ResolveHostIpsFn,
): Promise<void> {
  if (!resolveHostIps) {
    return;
  }

  const hostname = url.hostname.toLowerCase();
  if (hostname.startsWith("[") || hostname.includes(":")) {
    // IPv6 literal was already validated by validatePublicUrl
    return;
  }

  const hostNoTrailingDot = hostname.endsWith(".") ? hostname.slice(0, -1) : hostname;
  if (parseIpv4Dotted(hostNoTrailingDot) !== null) {
    // IPv4 literal was already validated by validatePublicUrl
    return;
  }

  const remaining = deadlineMs - Date.now();
  if (remaining <= 0) {
    throw new FetchLimitError(
      "FETCH_TIMEOUT",
      `Request to ${url.toString()} timed out after ${timeoutMs}ms during DNS resolution`,
    );
  }

  const dnsController = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;

  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      dnsController.abort();
      reject(
        new FetchLimitError(
          "FETCH_TIMEOUT",
          `Request to ${url.toString()} timed out after ${timeoutMs}ms during DNS resolution`,
        ),
      );
    }, remaining);
  });
  timeoutPromise.catch(() => {});

  let resolvedIps: string[];
  try {
    resolvedIps = await Promise.race([
      resolveHostIps(hostNoTrailingDot, dnsController.signal),
      timeoutPromise,
    ]);
  } catch (error) {
    if (timedOut) {
      throw new FetchLimitError(
        "FETCH_TIMEOUT",
        `Request to ${url.toString()} timed out after ${timeoutMs}ms during DNS resolution`,
      );
    }
    throw error;
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }

  if (!Array.isArray(resolvedIps) || resolvedIps.length === 0) {
    throw new SsrfBlockedError(
      `DNS resolution returned no IP addresses for host: ${hostNoTrailingDot}`,
    );
  }

  for (const rawIp of resolvedIps) {
    if (typeof rawIp !== "string" || !rawIp.trim()) {
      throw new SsrfBlockedError(`Invalid resolved IP address for host: ${hostNoTrailingDot}`);
    }
    const ip = rawIp.trim();
    if (isPrivateOrReservedIp(ip)) {
      throw new SsrfBlockedError(
        `Blocked resolved non-public IP address (${ip}) for host: ${hostNoTrailingDot}`,
      );
    }
  }
}

async function readBoundedBytes(
  response: Response,
  maxBytes: number,
  signal: AbortSignal,
  urlStr: string,
  timeoutMs: number,
): Promise<Uint8Array> {
  const makeTimeoutError = () =>
    new FetchLimitError("FETCH_TIMEOUT", `Request to ${urlStr} timed out after ${timeoutMs}ms`);

  if (signal.aborted) {
    void response.body?.cancel().catch(() => {});
    throw makeTimeoutError();
  }

  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declaredLength = Number(contentLengthHeader.trim());
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      void response.body?.cancel().catch(() => {});
      throw new FetchLimitError(
        "MAX_BYTES_EXCEEDED",
        `Response Content-Length (${declaredLength} bytes) exceeds limit (${maxBytes} bytes)`,
      );
    }
  }

  let onAbort: (() => void) | undefined;
  const abortPromise = new Promise<never>((_, reject) => {
    onAbort = () => reject(makeTimeoutError());
    signal.addEventListener("abort", onAbort, { once: true });
  });
  abortPromise.catch(() => {});

  let bodyStream = response.body;
  if (!bodyStream) {
    try {
      const blob = await Promise.race([response.blob(), abortPromise]);
      if (blob.size > maxBytes) {
        throw new FetchLimitError(
          "MAX_BYTES_EXCEEDED",
          `Response size (${blob.size} bytes) exceeds limit (${maxBytes} bytes)`,
        );
      }
      if (blob.size === 0) {
        if (onAbort) {
          signal.removeEventListener("abort", onAbort);
        }
        return new Uint8Array(0);
      }
      bodyStream = blob.stream();
    } catch (error) {
      if (onAbort) {
        signal.removeEventListener("abort", onAbort);
      }
      if (signal.aborted) {
        throw makeTimeoutError();
      }
      throw error;
    }
  }

  const reader = bodyStream.getReader();
  const onAbortCancel = () => {
    void reader.cancel().catch(() => {});
  };
  signal.addEventListener("abort", onAbortCancel, { once: true });

  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await Promise.race([reader.read(), abortPromise]);
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        void reader.cancel().catch(() => {});
        throw new FetchLimitError(
          "MAX_BYTES_EXCEEDED",
          `Response body exceeded maximum cap of ${maxBytes} bytes`,
        );
      }
      chunks.push(value);
    }
  } catch (error) {
    void reader.cancel().catch(() => {});
    if (signal.aborted) {
      throw makeTimeoutError();
    }
    throw error;
  } finally {
    if (onAbort) {
      signal.removeEventListener("abort", onAbort);
    }
    signal.removeEventListener("abort", onAbortCancel);
    try {
      reader.releaseLock();
    } catch {
      // Ignore lock release failure
    }
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

export async function safeFetch(
  rawUrl: string,
  options: SafeFetchOptions = {},
): Promise<SafeFetchResult> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new Error("No fetch implementation available");
  }

  const maxBytes = options.maxBytes ?? 2_097_152;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const maxRedirects = options.maxRedirects ?? 3;
  const method = options.method ?? "GET";
  const deadlineMs = Date.now() + timeoutMs;

  let currentUrl = validatePublicUrl(rawUrl);
  let redirectCount = 0;

  while (true) {
    await validateResolvedHostIps(currentUrl, deadlineMs, timeoutMs, options.resolveHostIps);

    const remainingBeforeFetch = deadlineMs - Date.now();
    if (remainingBeforeFetch <= 0) {
      throw new FetchLimitError(
        "FETCH_TIMEOUT",
        `Request to ${currentUrl.toString()} timed out after ${timeoutMs}ms`,
      );
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), remainingBeforeFetch);

    try {
      let response: Response;
      try {
        response = await fetchImpl(currentUrl.toString(), {
          method,
          headers: options.headers,
          redirect: "manual",
          signal: controller.signal,
        });
      } catch (error) {
        if (controller.signal.aborted) {
          throw new FetchLimitError(
            "FETCH_TIMEOUT",
            `Request to ${currentUrl.toString()} timed out after ${timeoutMs}ms`,
          );
        }
        throw error;
      }

      const location = response.headers.get("location");
      if (REDIRECT_STATUSES.has(response.status) && location !== null) {
        void response.body?.cancel().catch(() => {});
        if (redirectCount >= maxRedirects) {
          throw new FetchLimitError(
            "MAX_REDIRECTS_EXCEEDED",
            `Exceeded maximum redirect hops (${maxRedirects})`,
          );
        }
        let nextUrlRaw: string;
        try {
          nextUrlRaw = new URL(location, currentUrl).toString();
        } catch {
          throw new SsrfBlockedError(`Malformed redirect target: ${location}`);
        }
        currentUrl = validatePublicUrl(nextUrlRaw);
        redirectCount += 1;
        continue;
      }

      let bodyBytes: Uint8Array;
      if (method.toUpperCase() === "HEAD") {
        void response.body?.cancel().catch(() => {});
        bodyBytes = new Uint8Array(0);
      } else {
        bodyBytes = await readBoundedBytes(
          response,
          maxBytes,
          controller.signal,
          currentUrl.toString(),
          timeoutMs,
        );
      }
      const bodyText = new TextDecoder("utf-8", { fatal: false }).decode(bodyBytes);

      return {
        url: currentUrl.toString(),
        status: response.status,
        headers: response.headers,
        bodyBytes,
        bodyText,
        redirectCount,
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
