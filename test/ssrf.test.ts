import { EventEmitter } from "node:events";
import type http from "node:http";
import type https from "node:https";
import { describe, expect, test } from "bun:test";
import { createGuardedFetch } from "../apps/cli/src/guardedFetch.ts";
import {
  FetchLimitError,
  SsrfBlockedError,
  assertSafeUrl,
  isPrivateOrReservedIp,
  safeFetch,
  validatePublicUrl,
  type FetchLike,
} from "../packages/core/src/index.ts";

describe("SSRF and resource guard", () => {
  const blockedUrls = [
    "http://127.0.0.1/",
    "http://127.0.0.1:8080/admin",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/",
    "http://172.16.0.1/",
    "http://172.31.255.254/",
    "http://192.168.1.1/",
    "http://100.64.0.1/",
    "http://0.0.0.0/",
    "http://localhost/",
    "http://sub.localhost/",
    "http://printer.local/",
    "http://metadata.google.internal/",
    "http://service.internal/",
    "http://intranet/",
    "http://[::1]/",
    "http://[::]/",
    "http://[fc00::1]/",
    "http://[fd12:3456::1]/",
    "http://[fe80::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:169.254.169.254]/",
    "http://[::ffff:7f00:1]/",
    "http://0177.0.0.1/",
    "http://0x7f000001/",
    "http://0x7f.0.0.1/",
    "http://2130706433/",
    "http://127.1/",
    "ftp://example.com/file.txt",
    "file:///etc/passwd",
    "http://user:pass@example.com/",
    "https://user@example.com/",
  ];

  for (const url of blockedUrls) {
    test(`blocks ${url}`, () => {
      expect(() => validatePublicUrl(url)).toThrow(SsrfBlockedError);
    });
  }

  test("allows legitimate public HTTP/HTTPS URLs", () => {
    expect(validatePublicUrl("https://example.com/path?a=1").hostname).toBe("example.com");
    expect(validatePublicUrl("https://1.1.1.1/dns-query").hostname).toBe("1.1.1.1");
    expect(validatePublicUrl("https://[2606:4700:4700::1111]/").hostname).toBe("[2606:4700:4700::1111]");
  });

  test("blocks redirect to loopback or cloud metadata", async () => {
    const fetchImpl: FetchLike = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://public.example/start") {
        return new Response(null, {
          status: 302,
          headers: { Location: "http://127.0.0.1/secret" },
        });
      }
      if (url === "https://public.example/meta") {
        return new Response(null, {
          status: 301,
          headers: { Location: "http://169.254.169.254/latest/meta-data/" },
        });
      }
      return new Response("should never reach", { status: 200 });
    };

    await expect(safeFetch("https://public.example/start", { fetchImpl })).rejects.toThrow(
      SsrfBlockedError,
    );
    await expect(safeFetch("https://public.example/meta", { fetchImpl })).rejects.toThrow(
      SsrfBlockedError,
    );
  });

  test("enforces maxRedirects cap", async () => {
    let hop = 0;
    const fetchImpl: FetchLike = async () => {
      hop++;
      return new Response(null, {
        status: 302,
        headers: { Location: `https://public.example/hop-${hop}` },
      });
    };

    await expect(
      safeFetch("https://public.example/hop-0", { fetchImpl, maxRedirects: 2 }),
    ).rejects.toThrow(FetchLimitError);
  });

  test("aborts oversized streaming response body bomb even without Content-Length", async () => {
    let chunksServed = 0;
    const fetchImpl: FetchLike = async () => {
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          chunksServed++;
          controller.enqueue(new Uint8Array(64 * 1024)); // 64 KiB chunks
          if (chunksServed >= 100) {
            controller.close();
          }
        },
      });
      // Intentionally omit Content-Length (and even test lying small Content-Length)
      return new Response(stream, {
        status: 200,
        headers: { "Content-Length": "100" },
      });
    };

    await expect(
      safeFetch("https://public.example/bomb", { fetchImpl, maxBytes: 128 * 1024 }),
    ).rejects.toThrow(FetchLimitError);
    // Should cancel stream early instead of buffering all 100 chunks
    expect(chunksServed).toBeLessThan(10);
  });

  test("SsrfBlockedError carries HTTP statusCode 403", () => {
    const err = new SsrfBlockedError("blocked");
    expect(err.statusCode).toBe(403);
    expect(err.code).toBe("SSRF_BLOCKED");
  });

  test("times out cleanly when response body streams slower than timeoutMs", async () => {
    let streamCanceled = false;
    const fetchImpl: FetchLike = async () => {
      let sentFirstChunk = false;
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (!sentFirstChunk) {
            sentFirstChunk = true;
            controller.enqueue(new TextEncoder().encode("partial-"));
            return;
          }
          // Stall indefinitely until canceled by timeout
          return new Promise(() => {});
        },
        cancel() {
          streamCanceled = true;
        },
      });
      return new Response(stream, { status: 200 });
    };

    try {
      await safeFetch("https://public.example/slow-body", { fetchImpl, timeoutMs: 40 });
      expect.unreachable("Expected FETCH_TIMEOUT error");
    } catch (error) {
      expect(error).toBeInstanceOf(FetchLimitError);
      expect((error as FetchLimitError).code).toBe("FETCH_TIMEOUT");
    }
    expect(streamCanceled).toBe(true);
  });

  test("blocks public hostnames resolving to loopback, metadata, or private IPs via resolveHostIps with zero outbound fetch", async () => {
    let fetchCalls = 0;
    const fetchImpl: FetchLike = async (input) => {
      fetchCalls++;
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://redirector.example/hop") {
        return new Response(null, {
          status: 302,
          headers: { Location: "https://rebind-meta.example/secret" },
        });
      }
      return new Response("ok", { status: 200 });
    };

    const resolveMap: Record<string, string[]> = {
      "rebind-loopback.example": ["127.0.0.1"],
      "rebind-meta.example": ["169.254.169.254"],
      "rebind-v6.example": ["::1"],
      "redirector.example": ["93.184.216.34"],
      "good.example": ["93.184.216.34"],
    };
    const resolveHostIps = async (hostname: string) => resolveMap[hostname] ?? [];

    // Direct rebinding to 127.0.0.1 -> blocked with zero fetch calls
    await expect(
      safeFetch("https://rebind-loopback.example/test", { fetchImpl, resolveHostIps }),
    ).rejects.toThrow(SsrfBlockedError);
    expect(fetchCalls).toBe(0);

    // Direct rebinding to 169.254.169.254 -> blocked with zero fetch calls
    await expect(
      safeFetch("https://rebind-meta.example/latest/meta-data/", { fetchImpl, resolveHostIps }),
    ).rejects.toThrow(SsrfBlockedError);
    expect(fetchCalls).toBe(0);

    // Direct rebinding to IPv6 loopback ::1 -> blocked with zero fetch calls
    await expect(
      safeFetch("https://rebind-v6.example/", { fetchImpl, resolveHostIps }),
    ).rejects.toThrow(SsrfBlockedError);
    expect(fetchCalls).toBe(0);

    // Redirect hop resolving to 169.254.169.254 -> initial fetch allowed, redirect hop blocked before fetch
    await expect(
      safeFetch("https://redirector.example/hop", { fetchImpl, resolveHostIps }),
    ).rejects.toThrow(SsrfBlockedError);
    expect(fetchCalls).toBe(1);

    // Legitimate public resolution succeeds
    const ok = await safeFetch("https://good.example/ok", { fetchImpl, resolveHostIps });
    expect(ok.status).toBe(200);
    expect(ok.bodyText).toBe("ok");
    expect(fetchCalls).toBe(2);
  });

  test("exports isPrivateOrReservedIp and assertSafeUrl accurately", () => {
    expect(isPrivateOrReservedIp("127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("169.254.169.254")).toBe(true);
    expect(isPrivateOrReservedIp("10.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("::1")).toBe(true);
    expect(isPrivateOrReservedIp("fe80::1")).toBe(true);
    expect(isPrivateOrReservedIp("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("not-an-ip")).toBe(true);
    expect(isPrivateOrReservedIp("93.184.216.34")).toBe(false);
    expect(isPrivateOrReservedIp("2606:4700:4700::1111")).toBe(false);
    expect(assertSafeUrl("https://example.com/a").hostname).toBe("example.com");
    expect(() => assertSafeUrl("http://127.0.0.1/")).toThrow(SsrfBlockedError);
  });

  test("enforces total timeoutMs budget across slow resolveHostIps and non-resolving adversarial stream cancel()", async () => {
    // 1. Slow DNS resolution exceeds timeoutMs -> aborts with FETCH_TIMEOUT and zero fetch call
    let fetchInvoked = false;
    let dnsSignalAborted = false;
    const startDns = Date.now();
    try {
      await safeFetch("https://slow-dns.example/page", {
        timeoutMs: 45,
        resolveHostIps: async (_host, signal) => {
          signal?.addEventListener("abort", () => {
            dnsSignalAborted = true;
          });
          return new Promise(() => {});
        },
        fetchImpl: async () => {
          fetchInvoked = true;
          return new Response("ok", { status: 200 });
        },
      });
      expect.unreachable("Expected FETCH_TIMEOUT for slow DNS resolution");
    } catch (error) {
      expect(error).toBeInstanceOf(FetchLimitError);
      expect((error as FetchLimitError).code).toBe("FETCH_TIMEOUT");
    }
    expect(fetchInvoked).toBe(false);
    expect(dnsSignalAborted).toBe(true);
    expect(Date.now() - startDns).toBeLessThan(500);

    // 2. Adversarial stream whose cancel() returns a never-resolving Promise must NOT hang on oversize or timeout
    let cancelCalled = false;
    const hangingCancelFetch: FetchLike = async () => {
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          controller.enqueue(new Uint8Array(64 * 1024));
        },
        cancel() {
          cancelCalled = true;
          return new Promise(() => {}); // Never resolves!
        },
      });
      return new Response(stream, { status: 200 });
    };

    const startOversize = Date.now();
    await expect(
      safeFetch("https://public.example/hang-cancel", {
        fetchImpl: hangingCancelFetch,
        maxBytes: 16 * 1024,
        timeoutMs: 1_000,
      }),
    ).rejects.toThrow(FetchLimitError);
    expect(cancelCalled).toBe(true);
    expect(Date.now() - startOversize).toBeLessThan(500);
  });

  test("createGuardedFetch blocks DNS-to-private-IP with zero socket open and connects directly to validated IP with original Host + SNI", async () => {
    let socketOpens = 0;
    const capturedOpts: Array<https.RequestOptions | http.RequestOptions> = [];

    const makeMockRequest = (statusCode: number, headers: Record<string, string>, bodyText: string) => {
      return (
        opts: https.RequestOptions | http.RequestOptions,
        callback?: (res: http.IncomingMessage) => void,
      ) => {
        socketOpens++;
        capturedOpts.push(opts);
        const req = new EventEmitter() as unknown as http.ClientRequest;
        (req as unknown as { write: () => boolean }).write = () => true;
        (req as unknown as { destroy: () => http.ClientRequest }).destroy = () => req;
        (req as unknown as { end: () => http.ClientRequest }).end = () => {
          queueMicrotask(() => {
            const res = new EventEmitter() as unknown as http.IncomingMessage;
            res.statusCode = statusCode;
            res.statusMessage = statusCode === 302 ? "Found" : "OK";
            res.headers = headers;
            res.complete = false;
            (res as unknown as { resume: () => http.IncomingMessage }).resume = () => res;
            (res as unknown as { destroy: () => http.IncomingMessage }).destroy = () => res;
            callback?.(res);
            if (bodyText) {
              res.emit("data", new TextEncoder().encode(bodyText));
            }
            res.complete = true;
            res.emit("end");
          });
          return req;
        };
        return req;
      };
    };

    // 1. Private/metadata/mixed/empty DNS answers MUST throw SsrfBlockedError (403) with ZERO socket open
    const blockedCases: Array<Array<{ address: string; family: number }>> = [
      [{ address: "127.0.0.1", family: 4 }],
      [{ address: "169.254.169.254", family: 4 }],
      [{ address: "::1", family: 6 }],
      [
        { address: "93.184.216.34", family: 4 },
        { address: "10.0.0.8", family: 4 },
      ],
      [],
    ];

    for (const records of blockedCases) {
      const guarded = createGuardedFetch({
        lookupFn: async () => records,
        httpRequest: makeMockRequest(200, {}, "nope"),
        httpsRequest: makeMockRequest(200, {}, "nope"),
      });
      try {
        await guarded("https://rebind.example/secret");
        expect.unreachable("Expected SsrfBlockedError");
      } catch (error) {
        expect(error).toBeInstanceOf(SsrfBlockedError);
        expect((error as SsrfBlockedError).statusCode).toBe(403);
      }
    }
    expect(socketOpens).toBe(0);

    // 2. Public IP connects directly to validated IP with original Host header, SNI servername, and manual redirects (302 returned as-is)
    const guardedHttps = createGuardedFetch({
      lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
      httpsRequest: makeMockRequest(
        302,
        { location: "http://127.0.0.1/internal", "content-type": "text/plain" },
        "redirecting",
      ),
    });

    const redirectRes = await guardedHttps("https://public.example:8443/hello?x=1", {
      headers: { "X-Custom": "1", Host: "spoofed.evil" },
    });
    expect(socketOpens).toBe(1);
    expect(redirectRes.status).toBe(302);
    expect(redirectRes.headers.get("location")).toBe("http://127.0.0.1/internal");
    expect(await redirectRes.text()).toBe("redirecting");

    const opts = capturedOpts[0] as https.RequestOptions;
    expect(opts.host).toBe("93.184.216.34");
    expect(opts.port).toBe(8443);
    expect(opts.path).toBe("/hello?x=1");
    expect(opts.servername).toBe("public.example");
    expect((opts.headers as Record<string, string>)["host"]).toBe("public.example:8443");
    expect((opts.headers as Record<string, string>)["x-custom"]).toBe("1");
  });
});
