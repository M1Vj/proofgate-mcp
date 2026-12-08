import { describe, expect, test } from "bun:test";
import { createWorkerHandler } from "../apps/worker/src/index.ts";
import {
  buildPaymentRequiredPayload,
  type PaymentRequiredPayload,
  type WorkerEnv,
  type X402PaymentRequirement,
} from "../apps/worker/src/paymentGate.ts";
import {
  sha256Hex,
  verifyReceiptHash,
  type FetchLike,
  type ProofGateReceiptV1,
  type ProofGateToolName,
} from "../packages/core/src/index.ts";

function decodeBase64Json<T>(header: string | null): T {
  expect(header).toBeTruthy();
  const decoded = atob(header!);
  return JSON.parse(decoded) as T;
}

function encodeBase64Json(value: unknown): string {
  return btoa(JSON.stringify(value));
}

function makeValidPaymentSignature(
  tool: ProofGateToolName,
  resourceUrl: string,
  env: WorkerEnv,
  overrides: {
    x402Version?: unknown;
    accepted?: Record<string, unknown>;
    payload?: unknown;
  } = {},
): string {
  const reqPayload = buildPaymentRequiredPayload(tool, resourceUrl, env, "req");
  const accepted = overrides.accepted ?? reqPayload.accepts[0];
  return encodeBase64Json({
    x402Version: overrides.x402Version !== undefined ? overrides.x402Version : 2,
    resource: reqPayload.resource,
    accepted,
    payload:
      overrides.payload !== undefined
        ? overrides.payload
        : {
            signature: "0xdeadbeef0123456789",
            authorization: { from: "0xpayer", to: reqPayload.accepts[0].payTo },
          },
  });
}

function assertStrictX402V2FacilitatorBody(rawBody: string): {
  x402Version: number;
  paymentPayload: Record<string, unknown>;
  paymentRequirements: X402PaymentRequirement;
} {
  const parsed = JSON.parse(rawBody) as Record<string, unknown>;
  if ("paymentHeader" in parsed) {
    throw new Error("x402 v2 violation: forbidden paymentHeader field present");
  }
  if (parsed["x402Version"] !== 2) {
    throw new Error(`x402 v2 violation: expected x402Version 2, got ${String(parsed["x402Version"])}`);
  }
  if (
    !parsed["paymentPayload"] ||
    typeof parsed["paymentPayload"] !== "object" ||
    Array.isArray(parsed["paymentPayload"])
  ) {
    throw new Error("x402 v2 violation: missing paymentPayload object");
  }
  const reqs = parsed["paymentRequirements"] as Record<string, unknown> | undefined;
  if (!reqs || typeof reqs !== "object" || Array.isArray(reqs)) {
    throw new Error("x402 v2 violation: missing paymentRequirements object");
  }
  for (const forbidden of ["resource", "description", "mimeType", "maxAmountRequired"]) {
    if (forbidden in reqs) {
      throw new Error(`x402 v2 violation: forbidden field '${forbidden}' inside paymentRequirements`);
    }
  }
  const extra = reqs["extra"] as Record<string, unknown> | undefined;
  if (!extra || extra["name"] !== "USD Coin" || extra["version"] !== "2") {
    throw new Error("x402 v2 violation: paymentRequirements.extra must be { name: 'USD Coin', version: '2' } on Base mainnet");
  }
  return parsed as unknown as {
    x402Version: number;
    paymentPayload: Record<string, unknown>;
    paymentRequirements: X402PaymentRequirement;
  };
}

function createStrictMockFacilitator(options: {
  verifyResult?: { status?: number; body: Record<string, unknown> };
  settleResult?: { status?: number; body: Record<string, unknown> };
  onCall?: (url: string, body: Record<string, unknown>) => void;
}): FetchLike {
  return async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const rawBody = typeof init?.body === "string" ? init.body : "";
    let validated: Record<string, unknown>;
    try {
      validated = assertStrictX402V2FacilitatorBody(rawBody) as unknown as Record<string, unknown>;
    } catch (error) {
      return new Response(JSON.stringify({ error: (error as Error).message }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      });
    }
    options.onCall?.(url, validated);

    if (url.endsWith("/verify")) {
      const cfg = options.verifyResult ?? { status: 200, body: { isValid: true } };
      return new Response(JSON.stringify(cfg.body), {
        status: cfg.status ?? 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.endsWith("/settle")) {
      const cfg = options.settleResult ?? {
        status: 200,
        body: { success: true, transaction: "0xabc123def456", network: "eip155:8453" },
      };
      return new Response(JSON.stringify(cfg.body), {
        status: cfg.status ?? 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("not found", { status: 404 });
  };
}

describe("Worker x402 v2 Payment Gate, DoH Precheck & MCP 2025-03-26 Endpoints", () => {
  const secretKey = "pg_live_test_secret_key_2026";

  test("free demo allowed within cap, paid request without header returns exact x402 v2 402 + PAYMENT-REQUIRED", async () => {
    const keyHash = await sha256Hex(secretKey);
    const baseEnv: WorkerEnv = {
      PROOFGATE_PAYMENT_MODE: "hybrid",
      PROOFGATE_X402_PAY_TO: "0x1111111111111111111111111111111111111111",
      PROOFGATE_X402_NETWORK: "eip155:8453",
      PROOFGATE_X402_FACILITATOR_URL: "https://facilitator.example",
      PROOFGATE_API_KEYS_SHA256: keyHash,
    };

    const worker = createWorkerHandler();

    // Discovery routes always free
    const healthRes = await worker.fetch(new Request("https://proofgate.example/health"), baseEnv);
    expect(healthRes.status).toBe(200);
    const wellKnownRes = await worker.fetch(
      new Request("https://proofgate.example/.well-known/mcp.json"),
      baseEnv,
    );
    expect(wellKnownRes.status).toBe(200);
    const manifest = (await wellKnownRes.json()) as { tools: unknown[] };
    expect(manifest.tools.length).toBe(5);

    // Free demo tier: verify_claim_grounding with <= 5 claims
    const freeDemoRes = await worker.fetch(
      new Request("https://proofgate.example/v1/verify_claim_grounding", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sources: [{ id: "s1", text: "Deterministic proof receipt." }],
          claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote: "Deterministic proof" }],
        }),
      }),
      baseEnv,
    );
    expect(freeDemoRes.status).toBe(200);
    const freeReceipt = (await freeDemoRes.json()) as ProofGateReceiptV1;
    expect(freeReceipt.status).toBe("pass");
    expect(await verifyReceiptHash(freeReceipt)).toBe(true);

    // Paid tier: > 5 claims without payment header -> strict x402 v2 402
    const sixClaims = Array.from({ length: 6 }, (_, i) => ({
      claim_id: `c${i + 1}`,
      source_id: "s1",
      verbatim_quote: "Deterministic",
    }));
    const gatedUrl = "https://proofgate.example/v1/verify_claim_grounding";
    const gatedRes = await worker.fetch(
      new Request(gatedUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sources: [{ id: "s1", text: "Deterministic proof receipt." }],
          claims: sixClaims,
        }),
      }),
      baseEnv,
    );

    expect(gatedRes.status).toBe(402);
    const parsedHeader = decodeBase64Json<PaymentRequiredPayload>(
      gatedRes.headers.get("PAYMENT-REQUIRED"),
    );
    const parsedBody = (await gatedRes.json()) as PaymentRequiredPayload;
    expect(parsedBody).toEqual(parsedHeader);
    expect(parsedHeader.x402Version).toBe(2);
    expect(parsedHeader.resource.url).toBe(gatedUrl);
    expect(parsedHeader.resource.mimeType).toBe("application/json");
    expect(parsedHeader.extensions).toEqual({});
    expect(parsedHeader.accepts.length).toBe(1);
    const accept = parsedHeader.accepts[0] as unknown as Record<string, unknown>;
    expect(accept["scheme"]).toBe("exact");
    expect(accept["network"]).toBe("eip155:8453");
    expect(accept["amount"]).toBe("5000");
    expect(accept["payTo"]).toBe("0x1111111111111111111111111111111111111111");
    expect(accept["extra"]).toEqual({ name: "USD Coin", version: "2" });
    expect("resource" in accept).toBe(false);
    expect("description" in accept).toBe(false);
    expect("mimeType" in accept).toBe(false);
    expect("maxAmountRequired" in accept).toBe(false);
  });

  test("rejects malformed or mismatched PAYMENT-SIGNATURE with 402 BEFORE calling facilitator", async () => {
    const env: WorkerEnv = {
      PROOFGATE_PAYMENT_MODE: "x402",
      PROOFGATE_X402_PAY_TO: "0x2222222222222222222222222222222222222222",
      PROOFGATE_X402_NETWORK: "eip155:8453",
      PROOFGATE_X402_FACILITATOR_URL: "https://facilitator.example",
    };

    const url = "https://proofgate.example/v1/verify_web_release";
    const paidBody = JSON.stringify({
      html: `<html><head><link rel="canonical" href="https://ok.example/" /></head></html>`,
    });

    let facilitatorCalls = 0;
    const worker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: () => {
          facilitatorCalls++;
        },
      }),
    });

    const reqTemplate = buildPaymentRequiredPayload("verify_web_release", url, env, "req").accepts[0];
    const invalidHeaders = [
      "not-valid-base64!!!",
      btoa("not-json"),
      makeValidPaymentSignature("verify_web_release", url, env, { x402Version: 1 }),
      makeValidPaymentSignature("verify_web_release", url, env, { payload: null }),
      makeValidPaymentSignature("verify_web_release", url, env, {
        accepted: { ...reqTemplate, amount: "1" },
      }),
      makeValidPaymentSignature("verify_web_release", url, env, {
        accepted: { ...reqTemplate, payTo: "0x9999999999999999999999999999999999999999" },
      }),
      makeValidPaymentSignature("verify_web_release", url, env, {
        accepted: { ...reqTemplate, network: "eip155:1" },
      }),
    ];

    for (const sig of invalidHeaders) {
      const res = await worker.fetch(
        new Request(url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "PAYMENT-SIGNATURE": sig,
          },
          body: paidBody,
        }),
        env,
      );
      expect(res.status).toBe(402);
      expect(res.headers.get("PAYMENT-REQUIRED")).toBeTruthy();
    }

    expect(facilitatorCalls).toBe(0);
  });

  test("enforces strict x402 v2 /verify + /settle wire schema, transaction hash check, and API keys", async () => {
    const keyHash = await sha256Hex(secretKey);
    const env: WorkerEnv = {
      PROOFGATE_PAYMENT_MODE: "hybrid",
      PROOFGATE_X402_PAY_TO: "0x2222222222222222222222222222222222222222",
      PROOFGATE_X402_NETWORK: "eip155:8453",
      PROOFGATE_X402_FACILITATOR_URL: "https://facilitator.example",
      PROOFGATE_API_KEYS_SHA256: keyHash,
    };

    const restUrl = "https://proofgate.example/v1/verify_web_release";
    const paidBody = JSON.stringify({
      html: `<html><head><link rel="canonical" href="https://ok.example/" /></head><body>OK</body></html>`,
      headers: {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
      },
      expected_canonical: "https://ok.example/",
    });
    const validSig = makeValidPaymentSignature("verify_web_release", restUrl, env);

    // 1. Facilitator throws network error -> MUST fail closed 402
    const unreachableWorker = createWorkerHandler({
      facilitatorFetchImpl: async () => {
        throw new Error("ECONNREFUSED");
      },
    });
    const unreachableRes = await unreachableWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
        body: paidBody,
      }),
      env,
    );
    expect(unreachableRes.status).toBe(402);

    // 2. Facilitator returns isValid: false -> MUST fail closed 402
    const invalidSigWorker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        verifyResult: { body: { isValid: false, invalidReason: "bad_signature" } },
      }),
    });
    const invalidSigRes = await invalidSigWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
        body: paidBody,
      }),
      env,
    );
    expect(invalidSigRes.status).toBe(402);

    // 3. Valid /verify + /settle -> 200 with base64 SettleResponse in PAYMENT-RESPONSE
    const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const validX402Worker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url, body) => calls.push({ url, body }),
        settleResult: {
          body: { success: true, transaction: "0xtx999", network: "eip155:8453" },
        },
      }),
    });
    const validX402Res = await validX402Worker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
        body: paidBody,
      }),
      env,
    );
    expect(validX402Res.status).toBe(200);
    expect(calls.map((c) => c.url)).toEqual([
      "https://facilitator.example/verify",
      "https://facilitator.example/settle",
    ]);
    const paymentResp = decodeBase64Json<{ success: boolean; transaction: string }>(
      validX402Res.headers.get("PAYMENT-RESPONSE"),
    );
    expect(paymentResp.success).toBe(true);
    expect(paymentResp.transaction).toBe("0xtx999");
    const x402Receipt = (await validX402Res.json()) as ProofGateReceiptV1;
    expect(x402Receipt.status).toBe("pass");
    expect(await verifyReceiptHash(x402Receipt)).toBe(true);

    // 4. /settle returns success: true WITHOUT non-empty transaction string -> MUST fail closed 402
    const missingTxWorker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        settleResult: { body: { success: true, transaction: "", network: "eip155:8453" } },
      }),
    });
    const missingTxRes = await missingTxWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
        body: paidBody,
      }),
      env,
    );
    expect(missingTxRes.status).toBe(402);
    expect(missingTxRes.headers.get("PAYMENT-RESPONSE")).toBeNull();

    // 5. Valid Bearer API key -> 200 on POST /mcp tools/call; invalid key -> 402
    const mcpPayload = JSON.stringify({
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: { name: "verify_web_release", arguments: JSON.parse(paidBody) },
    });

    const badKeyRes = await unreachableWorker.fetch(
      new Request("https://proofgate.example/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer wrong_key" },
        body: mcpPayload,
      }),
      env,
    );
    expect(badKeyRes.status).toBe(402);

    const goodKeyRes = await unreachableWorker.fetch(
      new Request("https://proofgate.example/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${secretKey}` },
        body: mcpPayload,
      }),
      env,
    );
    expect(goodKeyRes.status).toBe(200);
    const mcpBody = (await goodKeyRes.json()) as {
      result: { structuredContent: ProofGateReceiptV1; isError: boolean };
    };
    expect(mcpBody.result.isError).toBe(false);
    expect(await verifyReceiptHash(mcpBody.result.structuredContent)).toBe(true);
  });

  test("Worker default entrypoint runs Cloudflare DoH precheck: blocks private/metadata IP (403 + zero /settle) and fails closed on DoH failure (502 + zero /settle)", async () => {
    const env: WorkerEnv = {
      PROOFGATE_PAYMENT_MODE: "x402",
      PROOFGATE_X402_PAY_TO: "0x3333333333333333333333333333333333333333",
      PROOFGATE_X402_NETWORK: "eip155:8453",
      PROOFGATE_X402_FACILITATOR_URL: "https://facilitator.example",
    };

    const restUrl = "https://proofgate.example/v1/verify_web_release";
    const sig = makeValidPaymentSignature("verify_web_release", restUrl, env);

    // 1. Hostname resolves to 169.254.169.254 via Cloudflare DoH -> 403, ZERO target fetch, ZERO /settle
    let targetFetchCalls = 0;
    const dohCalls: string[] = [];
    const facilitatorCalls: string[] = [];
    const rebindWorker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => facilitatorCalls.push(url),
      }),
      dohFetchImpl: async (input) => {
        const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        dohCalls.push(u);
        const parsed = new URL(u);
        const type = parsed.searchParams.get("type");
        if (type === "A") {
          return new Response(
            JSON.stringify({ Status: 0, Answer: [{ type: 1, data: "169.254.169.254" }] }),
            { status: 200, headers: { "Content-Type": "application/dns-json" } },
          );
        }
        return new Response(JSON.stringify({ Status: 0, Answer: [] }), {
          status: 200,
          headers: { "Content-Type": "application/dns-json" },
        });
      },
      fetchImpl: async () => {
        targetFetchCalls++;
        return new Response("secret metadata", { status: 200 });
      },
    });

    const rebindRes = await rebindWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sig },
        body: JSON.stringify({ url: "https://metadata-rebind.example/latest" }),
      }),
      env,
    );
    expect(rebindRes.status).toBe(403);
    expect(targetFetchCalls).toBe(0);
    expect(dohCalls.length).toBe(2); // A + AAAA queried against cloudflare-dns.com
    expect(dohCalls.every((u) => u.startsWith("https://cloudflare-dns.com/dns-query?"))).toBe(true);
    expect(facilitatorCalls).toEqual(["https://facilitator.example/verify"]); // ZERO /settle

    // 2. DoH transport failure -> 502 OperationalFetchError, ZERO target fetch, ZERO /settle
    const dohFailFacilitatorCalls: string[] = [];
    const dohFailWorker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => dohFailFacilitatorCalls.push(url),
      }),
      dohFetchImpl: async () => {
        throw new Error("DoH network unreachable");
      },
      fetchImpl: async () => {
        targetFetchCalls++;
        return new Response("should not reach", { status: 200 });
      },
    });
    const dohFailRes = await dohFailWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sig },
        body: JSON.stringify({ url: "https://public.example/page" }),
      }),
      env,
    );
    expect(dohFailRes.status).toBe(502);
    expect(targetFetchCalls).toBe(0);
    expect(dohFailFacilitatorCalls).toEqual(["https://facilitator.example/verify"]);
  });

  test("triggers ZERO /settle on InvalidInputError (missing required fields) and OperationalFetchError (upstream failure/timeout)", async () => {
    const env: WorkerEnv = {
      PROOFGATE_PAYMENT_MODE: "x402",
      PROOFGATE_X402_PAY_TO: "0x4444444444444444444444444444444444444444",
      PROOFGATE_X402_NETWORK: "eip155:8453",
      PROOFGATE_X402_FACILITATOR_URL: "https://facilitator.example",
    };

    // 1. Missing required claim fields on verify_claim_grounding (>5 claims to trigger paid gate) -> 400 + ZERO /settle
    const invalidCalls: string[] = [];
    const invalidWorker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => invalidCalls.push(url),
      }),
    });
    const cgUrl = "https://proofgate.example/v1/verify_claim_grounding";
    const cgSig = makeValidPaymentSignature("verify_claim_grounding", cgUrl, env);
    const missingFieldClaims = Array.from({ length: 6 }, (_, i) => ({
      claim_id: `c${i + 1}`,
      source_id: "s1",
      // Missing required verbatim_quote!
    }));
    const invalidRes = await invalidWorker.fetch(
      new Request(cgUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": cgSig },
        body: JSON.stringify({
          sources: [{ id: "s1", text: "Some text." }],
          claims: missingFieldClaims,
        }),
      }),
      env,
    );
    expect(invalidRes.status).toBe(400);
    expect(invalidCalls).toEqual(["https://facilitator.example/verify"]); // ZERO /settle

    // 2. Operational upstream network error on verify_web_release -> 502 + ZERO /settle
    const opErrCalls: string[] = [];
    const opErrWorker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => opErrCalls.push(url),
      }),
      resolveHostIps: async () => ["93.184.216.34"],
      fetchImpl: async () => {
        throw new Error("ECONNRESET");
      },
    });
    const wrUrl = "https://proofgate.example/v1/verify_web_release";
    const wrSig = makeValidPaymentSignature("verify_web_release", wrUrl, env);
    const opErrRes = await opErrWorker.fetch(
      new Request(wrUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": wrSig },
        body: JSON.stringify({ url: "https://upstream-down.example/page" }),
      }),
      env,
    );
    expect(opErrRes.status).toBe(502);
    expect(opErrCalls).toEqual(["https://facilitator.example/verify"]); // ZERO /settle

    // 3. Operational upstream 503 on optional robots.txt -> 502 + ZERO /settle (while 404 still yields normal receipt)
    const opRobotsCalls: string[] = [];
    const opRobotsWorker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => opRobotsCalls.push(url),
      }),
      resolveHostIps: async () => ["93.184.216.34"],
      fetchImpl: async (input) => {
        const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (u === "https://site.example/page") {
          return new Response(`<html><head><link rel="canonical" href="https://site.example/page" /></head></html>`, {
            status: 200,
          });
        }
        return new Response("Bad Gateway", { status: 503 });
      },
    });
    const opRobotsRes = await opRobotsWorker.fetch(
      new Request(wrUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": wrSig },
        body: JSON.stringify({ url: "https://site.example/page", check_robots_txt: true }),
      }),
      env,
    );
    expect(opRobotsRes.status).toBe(502);
    expect(opRobotsCalls).toEqual(["https://facilitator.example/verify"]); // ZERO /settle
  });

  test("triggers ZERO /settle on nested SSRF redirects and supports MCP 2025-03-26 GET 405, notifications 202, and batch arrays", async () => {
    const env: WorkerEnv = {
      PROOFGATE_PAYMENT_MODE: "x402",
      PROOFGATE_X402_PAY_TO: "0x4444444444444444444444444444444444444444",
      PROOFGATE_X402_NETWORK: "eip155:8453",
      PROOFGATE_X402_FACILITATOR_URL: "https://facilitator.example",
    };

    const webCalls: string[] = [];
    const webWorker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => webCalls.push(url),
      }),
      resolveHostIps: async () => ["93.184.216.34"],
      fetchImpl: async (input, init) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (url === "https://site.example/page") {
          return new Response(`<html><head><link rel="canonical" href="https://site.example/page" /></head></html>`, {
            status: 200,
          });
        }
        if (url === "https://site.example/robots.txt" || url === "https://site.example/llms.txt") {
          return new Response(null, {
            status: 302,
            headers: { Location: "http://127.0.0.1/secret" },
          });
        }
        if (init?.method === "HEAD" && url === "https://shop.example/p/1") {
          return new Response(null, {
            status: 302,
            headers: { Location: "http://169.254.169.254/latest/meta-data/" },
          });
        }
        return new Response("ok", { status: 200 });
      },
    });

    const wrUrl = "https://proofgate.example/v1/verify_web_release";
    const wrSig = makeValidPaymentSignature("verify_web_release", wrUrl, env);

    const robotsRes = await webWorker.fetch(
      new Request(wrUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": wrSig },
        body: JSON.stringify({ url: "https://site.example/page", check_robots_txt: true }),
      }),
      env,
    );
    expect(robotsRes.status).toBe(403);
    expect(webCalls).toEqual(["https://facilitator.example/verify"]);

    // GET /mcp -> 405 Method Not Allowed with Allow: POST
    const getMcpRes = await webWorker.fetch(
      new Request("https://proofgate.example/mcp", { method: "GET" }),
      env,
    );
    expect(getMcpRes.status).toBe(405);
    expect(getMcpRes.headers.get("Allow")).toBe("POST");

    // ID-less ping -> 202 Accepted with empty body
    const notifPingRes = await webWorker.fetch(
      new Request("https://proofgate.example/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping" }),
      }),
      env,
    );
    expect(notifPingRes.status).toBe(202);
    expect(await notifPingRes.text()).toBe("");

    // JSON-RPC 2.0 batch array on /mcp
    const batchRes = await webWorker.fetch(
      new Request("https://proofgate.example/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify([
          { jsonrpc: "2.0", id: 1, method: "ping" },
          { jsonrpc: "2.0", method: "notifications/initialized" },
          { jsonrpc: "2.0", id: 2, method: "tools/list" },
        ]),
      }),
      env,
    );
    expect(batchRes.status).toBe(200);
    const batchBody = (await batchRes.json()) as Array<{ id: number }>;
    expect(batchBody.map((item) => item.id)).toEqual([1, 2]);
  });

  test("mixed free+paid MCP batch triggers ZERO /settle when paid item fails; DoH NXDOMAIN returns 502; api_key mode returns 401 without x402 header", async () => {
    const env: WorkerEnv = {
      PROOFGATE_PAYMENT_MODE: "x402",
      PROOFGATE_X402_PAY_TO: "0x4444444444444444444444444444444444444444",
      PROOFGATE_X402_NETWORK: "eip155:8453",
      PROOFGATE_X402_FACILITATOR_URL: "https://facilitator.example",
    };

    // 1. Mixed batch: item 0 is free-demo claim_grounding (succeeds), item 1 is paid web_release hitting SSRF (fails) -> ZERO /settle!
    const mixedCalls: string[] = [];
    const mixedWorker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => mixedCalls.push(url),
      }),
      resolveHostIps: async () => ["93.184.216.34"],
    });
    const mcpUrl = "https://proofgate.example/mcp";
    const mcpSig = makeValidPaymentSignature("verify_web_release", mcpUrl, env);
    const mixedRes = await mixedWorker.fetch(
      new Request(mcpUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": mcpSig },
        body: JSON.stringify([
          {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: {
              name: "verify_claim_grounding",
              arguments: {
                sources: [{ id: "s1", text: "Hello world." }],
                claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote: "Hello world." }],
              },
            },
          },
          {
            jsonrpc: "2.0",
            id: 2,
            method: "tools/call",
            params: {
              name: "verify_web_release",
              arguments: { url: "http://127.0.0.1/admin" },
            },
          },
        ]),
      }),
      env,
    );
    expect(mixedRes.status).toBe(200);
    expect(mixedRes.headers.get("PAYMENT-RESPONSE")).toBeNull();
    expect(mixedCalls).toEqual(["https://facilitator.example/verify"]); // ZERO /settle!
    const mixedJson = (await mixedRes.json()) as Array<{ id: number; result: { isError: boolean } }>;
    expect(mixedJson[0]?.result.isError).toBe(false);
    expect(mixedJson[1]?.result.isError).toBe(true);

    // 2. DoH NXDOMAIN (Status: 3) -> 502 OperationalFetchError (not 403) + ZERO /settle
    const nxCalls: string[] = [];
    const nxWorker = createWorkerHandler({
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => nxCalls.push(url),
      }),
      dohFetchImpl: async () => new Response(JSON.stringify({ Status: 3 }), { status: 200 }),
    });
    const wrUrl = "https://proofgate.example/v1/verify_web_release";
    const wrSig = makeValidPaymentSignature("verify_web_release", wrUrl, env);
    const nxRes = await nxWorker.fetch(
      new Request(wrUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": wrSig },
        body: JSON.stringify({ url: "https://nonexistent.invalid/page" }),
      }),
      env,
    );
    expect(nxRes.status).toBe(502);
    expect(nxCalls).toEqual(["https://facilitator.example/verify"]);

    // 3. PROOFGATE_PAYMENT_MODE="api_key" returns 401 + WWW-Authenticate without empty-payTo PAYMENT-REQUIRED header
    const apiKeyEnv: WorkerEnv = {
      PROOFGATE_PAYMENT_MODE: "api_key",
      PROOFGATE_API_KEYS_SHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    };
    const apiKeyRes = await mixedWorker.fetch(
      new Request(wrUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://public.example/page" }),
      }),
      apiKeyEnv,
    );
    expect(apiKeyRes.status).toBe(401);
    expect(apiKeyRes.headers.get("WWW-Authenticate")).toContain("Bearer");
    expect(apiKeyRes.headers.get("PAYMENT-REQUIRED")).toBeNull();

    // 4. GET /openapi.json serves a valid OpenAPI 3.0.2 spec covering all 5 tools (RapidAPI-compatible)
    const oaRes = await mixedWorker.fetch(new Request("https://proofgate.example/openapi.json"), apiKeyEnv);
    expect(oaRes.status).toBe(200);
    const oa = (await oaRes.json()) as { openapi: string; paths: Record<string, unknown> };
    expect(oa.openapi).toBe("3.0.2");
    expect(Object.keys(oa.paths)).toContain("/v1/verify_claim_grounding");
    expect(Object.keys(oa.paths)).toContain("/v1/verify_web_release");
  });
});
