import { lookup as dnsLookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import {
  OperationalFetchError,
  SsrfBlockedError,
  assertSafeUrl,
  isPrivateOrReservedIp,
  type FetchLike,
} from "../../../packages/core/src/index.ts";

export interface GuardedLookupAddress {
  address: string;
  family: number;
}

export type GuardedLookupFn = (
  hostname: string,
  options: { all: true; verbatim: true },
) => Promise<GuardedLookupAddress[]>;

export interface GuardedFetchOptions {
  lookupFn?: GuardedLookupFn;
  httpRequest?: (
    options: http.RequestOptions,
    callback?: (res: http.IncomingMessage) => void,
  ) => http.ClientRequest;
  httpsRequest?: (
    options: https.RequestOptions,
    callback?: (res: http.IncomingMessage) => void,
  ) => http.ClientRequest;
  defaultTimeoutMs?: number;
}

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

function createAbortError(message = "The operation was aborted."): Error {
  if (typeof DOMException !== "undefined") {
    return new DOMException(message, "AbortError");
  }
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

function isStrictIpv4Literal(host: string): boolean {
  const parts = host.split(".");
  return parts.length === 4 && parts.every((part) => /^(?:0|[1-9]\d{0,2})$/.test(part));
}

function mergeHeaders(
  input: string | URL | Request,
  init: RequestInit | undefined,
  pinnedHost: string,
): Record<string, string> {
  const headers: Record<string, string> = {};

  const applyHeaders = (source?: HeadersInit) => {
    if (!source) return;
    const h = new Headers(source);
    h.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (lower !== "host") {
        headers[lower] = value;
      }
    });
  };

  if (input instanceof Request) {
    applyHeaders(input.headers);
  }
  applyHeaders(init?.headers);
  headers["host"] = pinnedHost;
  return headers;
}

async function resolvePinnedAddress(
  url: URL,
  lookupFn: GuardedLookupFn,
  signal?: AbortSignal,
  timeoutMs = 10_000,
): Promise<{ ip: string; family: 4 | 6; servername?: string }> {
  const rawHostname = url.hostname.toLowerCase();
  const hostNoDot = rawHostname.endsWith(".") ? rawHostname.slice(0, -1) : rawHostname;

  // IPv6 literal (RFC 6066 forbids IP addresses in TLS SNI)
  if (rawHostname.startsWith("[") || rawHostname.includes(":")) {
    const bare =
      rawHostname.startsWith("[") && rawHostname.endsWith("]")
        ? rawHostname.slice(1, -1)
        : rawHostname;
    if (isPrivateOrReservedIp(bare)) {
      throw new SsrfBlockedError(`Blocked non-public IPv6 address: ${bare}`);
    }
    return { ip: bare, family: 6 };
  }

  // IPv4 literal (RFC 6066 forbids IP addresses in TLS SNI)
  if (isStrictIpv4Literal(hostNoDot)) {
    if (isPrivateOrReservedIp(hostNoDot)) {
      throw new SsrfBlockedError(`Blocked non-public IPv4 address: ${hostNoDot}`);
    }
    return { ip: hostNoDot, family: 4 };
  }

  if (signal?.aborted) {
    throw createAbortError();
  }

  let onAbort: (() => void) | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;

  const raceGuards: Promise<never>[] = [];
  if (signal) {
    const abortPromise = new Promise<never>((_, reject) => {
      onAbort = () => reject(createAbortError());
      signal.addEventListener("abort", onAbort, { once: true });
    });
    abortPromise.catch(() => {});
    raceGuards.push(abortPromise);
  } else {
    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        timedOut = true;
        reject(new OperationalFetchError(`DNS lookup timed out for ${hostNoDot}`, 504));
      }, timeoutMs);
    });
    timeoutPromise.catch(() => {});
    raceGuards.push(timeoutPromise);
  }

  let records: GuardedLookupAddress[];
  try {
    records = await Promise.race([
      lookupFn(hostNoDot, { all: true, verbatim: true }),
      ...raceGuards,
    ]);
  } catch (error) {
    if (error instanceof SsrfBlockedError || error instanceof OperationalFetchError) {
      throw error;
    }
    if (signal?.aborted) {
      throw createAbortError();
    }
    if (timedOut) {
      throw new OperationalFetchError(`DNS lookup timed out for ${hostNoDot}`, 504);
    }
    const message = error instanceof Error ? error.message : String(error);
    throw new OperationalFetchError(`DNS lookup failed for ${hostNoDot}: ${message}`, 502);
  } finally {
    if (onAbort && signal) {
      signal.removeEventListener("abort", onAbort);
    }
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new SsrfBlockedError(`DNS resolution returned no IP addresses for host: ${hostNoDot}`);
  }

  for (const record of records) {
    if (!record || typeof record.address !== "string" || isPrivateOrReservedIp(record.address)) {
      throw new SsrfBlockedError(
        `Blocked resolved non-public IP address (${String(record?.address ?? "")}) for host: ${hostNoDot}`,
      );
    }
  }

  const chosen = records[0]!;
  const chosenIp = chosen.address.trim();
  const family: 4 | 6 = chosen.family === 6 || chosenIp.includes(":") ? 6 : 4;
  return { ip: chosenIp, family, servername: hostNoDot };
}

export function createGuardedFetch(options: GuardedFetchOptions = {}): FetchLike {
  const lookupFn: GuardedLookupFn =
    options.lookupFn ??
    ((hostname, opts) => dnsLookup(hostname, opts) as Promise<GuardedLookupAddress[]>);
  const httpRequest = options.httpRequest ?? http.request;
  const httpsRequest = options.httpsRequest ?? https.request;
  const defaultTimeoutMs = options.defaultTimeoutMs ?? 10_000;

  return async function guardedFetch(
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> {
    const rawUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;

    const url = assertSafeUrl(rawUrl);
    const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
    const signal = init?.signal ?? (input instanceof Request ? input.signal : undefined);

    if (signal?.aborted) {
      throw createAbortError();
    }

    const pinned = await resolvePinnedAddress(url, lookupFn, signal, defaultTimeoutMs);

    if (signal?.aborted) {
      throw createAbortError();
    }

    const isHttps = url.protocol === "https:";
    const port = url.port ? Number(url.port) : isHttps ? 443 : 80;
    const path = `${url.pathname || "/"}${url.search}`;
    const headers = mergeHeaders(input, init, url.host);

    let bodyBuffer: Uint8Array | undefined;
    const rawBody = init?.body;
    if (typeof rawBody === "string") {
      bodyBuffer = new TextEncoder().encode(rawBody);
    } else if (rawBody instanceof Uint8Array) {
      bodyBuffer = rawBody;
    } else if (rawBody instanceof ArrayBuffer) {
      bodyBuffer = new Uint8Array(rawBody);
    } else if (ArrayBuffer.isView(rawBody)) {
      bodyBuffer = new Uint8Array(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
    }

    return new Promise<Response>((resolve, reject) => {
      let settled = false;
      let req: http.ClientRequest;

      const finishError = (err: unknown) => {
        if (settled) return;
        settled = true;
        cleanupAbort();
        reject(err);
      };

      const onAbort = () => {
        const abortErr = createAbortError();
        try {
          req.destroy(abortErr);
        } catch {
          // Ignore destroy failure
        }
        finishError(abortErr);
      };

      const cleanupAbort = () => {
        if (signal) {
          signal.removeEventListener("abort", onAbort);
        }
      };

      const requestOptions: https.RequestOptions = {
        host: pinned.ip,
        port,
        family: pinned.family,
        method,
        path,
        headers,
        ...(isHttps && pinned.servername ? { servername: pinned.servername } : {}),
      };

      const handleResponse = (res: http.IncomingMessage) => {
        if (settled) {
          res.resume();
          res.destroy();
          return;
        }
        settled = true;

        const webHeaders = new Headers();
        for (const [key, value] of Object.entries(res.headers)) {
          if (Array.isArray(value)) {
            for (const item of value) {
              webHeaders.append(key, item);
            }
          } else if (typeof value === "string") {
            webHeaders.append(key, value);
          }
        }

        const status = res.statusCode ?? 502;
        const statusText = res.statusMessage ?? "";

        if (method === "HEAD" || NULL_BODY_STATUSES.has(status)) {
          cleanupAbort();
          res.resume();
          res.destroy();
          resolve(new Response(null, { status, statusText, headers: webHeaders }));
          return;
        }

        let streamClosed = false;
        let detachStreamAbort = () => {};
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            const onStreamAbort = () => {
              if (streamClosed) return;
              streamClosed = true;
              cleanupAbort();
              const abortErr = createAbortError();
              try {
                controller.error(abortErr);
              } catch {
                // Ignore if already closed
              }
              res.destroy();
              req.destroy();
            };

            if (signal) {
              signal.removeEventListener("abort", onAbort);
              if (signal.aborted) {
                onStreamAbort();
                return;
              }
              signal.addEventListener("abort", onStreamAbort, { once: true });
            }

            detachStreamAbort = () => {
              if (signal) {
                signal.removeEventListener("abort", onStreamAbort);
              }
            };

            res.on("data", (chunk: Buffer | Uint8Array) => {
              if (streamClosed) return;
              const copy = new Uint8Array(chunk.byteLength);
              copy.set(chunk);
              controller.enqueue(copy);
            });

            res.on("end", () => {
              if (streamClosed) return;
              streamClosed = true;
              detachStreamAbort();
              try {
                controller.close();
              } catch {
                // Ignore close after cancel
              }
            });

            res.on("error", (err) => {
              if (streamClosed) return;
              streamClosed = true;
              detachStreamAbort();
              try {
                controller.error(err);
              } catch {
                // Ignore error after close
              }
            });

            res.on("close", () => {
              if (streamClosed) return;
              streamClosed = true;
              detachStreamAbort();
              if (!res.complete) {
                try {
                  controller.error(new OperationalFetchError("Upstream connection closed prematurely", 502));
                } catch {
                  // Ignore
                }
              } else {
                try {
                  controller.close();
                } catch {
                  // Ignore
                }
              }
            });
          },
          cancel() {
            streamClosed = true;
            detachStreamAbort();
            res.destroy();
            req.destroy();
          },
        });

        resolve(new Response(stream, { status, statusText, headers: webHeaders }));
      };

      try {
        req = isHttps ? httpsRequest(requestOptions, handleResponse) : httpRequest(requestOptions, handleResponse);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        finishError(new OperationalFetchError(`Failed to open guarded connection: ${message}`, 502));
        return;
      }

      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }

      req.on("error", (err) => {
        if (signal?.aborted) {
          finishError(createAbortError());
          return;
        }
        const message = err instanceof Error ? err.message : String(err);
        finishError(new OperationalFetchError(`Guarded network request failed: ${message}`, 502));
      });

      if (bodyBuffer && bodyBuffer.byteLength > 0) {
        req.write(bodyBuffer);
      }
      req.end();
    });
  };
}
