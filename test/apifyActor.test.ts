import { describe, expect, test } from "bun:test";
import {
  createApifyChargeEvent,
  createApifyStandbyHandler,
  detectStandbyMode,
  resolveStandbyPort,
  runSingleActorMode,
  startActorEntrypoint,
  type ApifyPpeEventName,
  type ApifySdkLike,
} from "../apps/apify-actor/src/main.ts";
import {
  InvalidInputError,
  OperationalFetchError,
  ProofGateError,
  SsrfBlockedError,
  verifyReceiptHash,
  type FetchLike,
  type ProofGateReceiptV1,
} from "../packages/core/src/index.ts";

describe("Apify Standby & Single-Run Pay-Per-Event Actor", () => {
  test("real pinned apify@3.8.0 package exports Actor.charge, Actor.fail, Actor.exit, Actor.init, Actor.getInput, Actor.pushData", async () => {
    const apifyMod = await import("apify");
    expect(apifyMod.Actor).toBeDefined();
    expect(typeof apifyMod.Actor.charge).toBe("function");
    expect(typeof apifyMod.Actor.fail).toBe("function");
    expect(typeof apifyMod.Actor.exit).toBe("function");
    expect(typeof apifyMod.Actor.init).toBe("function");
    expect(typeof apifyMod.Actor.getInput).toBe("function");
    expect(typeof apifyMod.Actor.pushData).toBe("function");
  });

  test("charges exact PPE event once on success and triggers ZERO charges on invalid input, operational fetch error, SSRF, or discovery", async () => {
    const charges: Array<{ eventName: ApifyPpeEventName; count: number }> = [];
    const handler = createApifyStandbyHandler({
      chargeEvent: (eventName, count) => {
        charges.push({ eventName, count });
      },
      fetchImpl: async (input) => {
        const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (u === "https://down.example/page") {
          throw new Error("ECONNREFUSED");
        }
        return new Response("ok", { status: 200 });
      },
    });

    // Readiness probe -> 200, 0 charges
    const probeRes = await handler.fetch(
      new Request("http://localhost:4321/", {
        headers: { "x-apify-container-server-readiness-probe": "1" },
      }),
    );
    expect(probeRes.status).toBe(200);
    expect(charges).toEqual([]);

    // GET /mcp -> 405 Method Not Allowed with Allow: POST
    const getMcpRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", { method: "GET" }),
    );
    expect(getMcpRes.status).toBe(405);
    expect(getMcpRes.headers.get("Allow")).toBe("POST");

    // ID-less ping -> 202 Accepted (empty body), 0 charges
    const notifPingRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping" }),
      }),
    );
    expect(notifPingRes.status).toBe(202);
    expect(await notifPingRes.text()).toBe("");
    expect(charges).toEqual([]);

    // Invalid input (missing required verbatim_quote field) via REST -> 400, 0 charges
    const missingFieldRestRes = await handler.fetch(
      new Request("http://localhost:4321/v1/verify_claim_grounding", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sources: [{ id: "s1", text: "Hello" }],
          claims: [{ claim_id: "c1", source_id: "s1" }],
        }),
      }),
    );
    expect(missingFieldRestRes.status).toBe(400);
    expect(charges).toEqual([]);

    // Invalid input via MCP -> isError: true, 0 charges
    const invalidRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "verify_claim_grounding", arguments: { sources: [], claims: [] } },
        }),
      }),
    );
    expect(invalidRes.status).toBe(200);
    const invalidBody = (await invalidRes.json()) as { result: { isError: boolean } };
    expect(invalidBody.result.isError).toBe(true);
    expect(charges).toEqual([]);

    // Operational fetch failure via REST -> 502, 0 charges
    const opFailRes = await handler.fetch(
      new Request("http://localhost:4321/v1/verify_web_release", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://down.example/page" }),
      }),
    );
    expect(opFailRes.status).toBe(502);
    expect(charges).toEqual([]);

    // SSRF rejection via REST -> 403, 0 charges
    const ssrfRes = await handler.fetch(
      new Request("http://localhost:4321/v1/verify_web_release", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" }),
      }),
    );
    expect(ssrfRes.status).toBe(403);
    expect(charges).toEqual([]);

    // Valid MCP tools/call -> charges grounding-check once
    const validMcpRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "verify_claim_grounding",
            arguments: {
              sources: [{ id: "s1", text: "Apify PPE billing works." }],
              claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote: "Apify PPE" }],
            },
          },
        }),
      }),
    );
    expect(validMcpRes.status).toBe(200);
    const validMcpBody = (await validMcpRes.json()) as {
      result: { structuredContent: ProofGateReceiptV1; isError: boolean };
    };
    expect(validMcpBody.result.isError).toBe(false);
    expect(await verifyReceiptHash(validMcpBody.result.structuredContent)).toBe(true);
    expect(charges).toEqual([{ eventName: "grounding-check", count: 1 }]);

    // Valid REST call for merchant feed -> charges merchant-feed-check once
    const feedRes = await handler.fetch(
      new Request("http://localhost:4321/v1/verify_merchant_feed", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          tsv_content:
            "id\ttitle\tdescription\tlink\timage_link\tavailability\tprice\n1\tHat\tWool hat\thttps://shop.example/hat\thttps://cdn.shop.example/hat.jpg\tin_stock\t15.00 USD",
        }),
      }),
    );
    expect(feedRes.status).toBe(200);
    expect(charges).toEqual([
      { eventName: "grounding-check", count: 1 },
      { eventName: "merchant-feed-check", count: 1 },
    ]);
  });

  test("single-run failure calls Actor.fail(), does NOT call Actor.exit(), and triggers ZERO charges", async () => {
    let initCalled = false;
    let exitCalled = false;
    const failMessages: string[] = [];
    let chargeCalls = 0;

    const failSdk: ApifySdkLike = {
      Actor: {
        init: async () => {
          initCalled = true;
        },
        exit: async () => {
          exitCalled = true;
        },
        fail: async (msg?: string) => {
          failMessages.push(msg ?? "");
        },
        getInput: async () =>
          ({
            tool: "verify_claim_grounding",
            arguments: {
              sources: [{ id: "s1", text: "Hello" }],
              claims: [{ source_id: "s1" }], // Missing required verbatim_quote
            },
          }) as never,
        pushData: async () => {},
        charge: async () => {
          chargeCalls++;
          return { eventChargeLimitReached: false, chargedCount: 1 };
        },
      },
    };

    await expect(
      startActorEntrypoint({
        loadSdk: async () => failSdk,
        env: { APIFY_IS_AT_HOME: "1" },
      }),
    ).rejects.toThrow(InvalidInputError);

    expect(initCalled).toBe(true);
    expect(failMessages.length).toBe(1);
    expect(failMessages[0]).toContain("verbatim_quote");
    expect(exitCalled).toBe(false);
    expect(chargeCalls).toBe(0);

    // Single-run success calls Actor.exit() and does NOT call Actor.fail()
    let okExitCalled = false;
    let okFailCalled = false;
    let okChargeCalls = 0;
    const okSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {
          okExitCalled = true;
        },
        fail: async () => {
          okFailCalled = true;
        },
        getInput: async () =>
          ({
            tool: "verify_claim_grounding",
            arguments: {
              sources: [{ id: "s1", text: "Hello world" }],
              claims: [{ source_id: "s1", verbatim_quote: "Hello" }],
            },
          }) as never,
        pushData: async () => {},
        charge: async () => {
          okChargeCalls++;
          return { eventChargeLimitReached: false, chargedCount: 1 };
        },
      },
    };

    await startActorEntrypoint({
      loadSdk: async () => okSdk,
      env: { APIFY_IS_AT_HOME: "1" },
    });
    expect(okExitCalled).toBe(true);
    expect(okFailCalled).toBe(false);
    expect(okChargeCalls).toBe(1);
  });

  test("ACTOR_WEB_SERVER_PORT alone selects Standby mode and respects port priority and single-run override", async () => {
    expect(detectStandbyMode({ ACTOR_WEB_SERVER_PORT: "4321" })).toBe(true);
    expect(detectStandbyMode({ ACTOR_STANDBY_PORT: "8080" })).toBe(true);
    expect(detectStandbyMode({ APIFY_META_ORIGIN: "STANDBY" })).toBe(true);
    expect(detectStandbyMode({ PROOFGATE_ACTOR_MODE: "standby" })).toBe(true);
    expect(
      detectStandbyMode({
        APIFY_IS_AT_HOME: "1",
        APIFY_META_ORIGIN: "WEB",
        ACTOR_WEB_SERVER_PORT: "4321",
      }),
    ).toBe(false);
    expect(
      detectStandbyMode({
        APIFY_IS_AT_HOME: "1",
        APIFY_META_ORIGIN: "API",
        ACTOR_WEB_SERVER_PORT: "4321",
      }),
    ).toBe(false);
    expect(
      detectStandbyMode({
        ACTOR_WEB_SERVER_PORT: "4321",
        PROOFGATE_ACTOR_MODE: "single-run",
      }),
    ).toBe(false);
    expect(detectStandbyMode({})).toBe(false);

    expect(
      resolveStandbyPort({
        ACTOR_WEB_SERVER_PORT: "5001",
        ACTOR_STANDBY_PORT: "5002",
        APIFY_CONTAINER_PORT: "5003",
      }),
    ).toBe(5001);
    expect(resolveStandbyPort({ ACTOR_STANDBY_PORT: "5002", APIFY_CONTAINER_PORT: "5003" })).toBe(5002);
    expect(resolveStandbyPort({ APIFY_CONTAINER_PORT: "5003" })).toBe(5003);
    expect(resolveStandbyPort({})).toBe(4321);

    const boundPorts: number[] = [];
    const standbySdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        fail: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async () => ({ eventChargeLimitReached: false, chargedCount: 1 }),
      },
    };
    await startActorEntrypoint({
      loadSdk: async () => standbySdk,
      env: { ACTOR_WEB_SERVER_PORT: "4399" },
      serve: (port) => {
        boundPorts.push(port);
      },
    });
    expect(boundPorts).toEqual([4399]);
  });

  test("fails closed when Actor.charge is missing, returns null/undefined, eventChargeLimitReached: true, or chargedCount < count", async () => {
    // 1. Missing Actor.charge function at startup -> throws immediately
    const brokenSdk = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
      },
    } as unknown as ApifySdkLike;
    expect(() => createApifyChargeEvent(brokenSdk, { APIFY_IS_AT_HOME: "1" })).toThrow(
      /Actor\.charge/,
    );

    // 2. chargeRes == null -> 402
    const nullChargeSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async () => null,
      },
    };
    const nullCharge = createApifyChargeEvent(nullChargeSdk, { APIFY_IS_AT_HOME: "1" });
    await expect(nullCharge("grounding-check", 1)).rejects.toThrow(ProofGateError);

    // 3. chargedCount < expected -> 402
    const underchargedSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async () => ({ eventChargeLimitReached: false, chargedCount: 0 }),
      },
    };
    const undercharge = createApifyChargeEvent(underchargedSdk, { APIFY_IS_AT_HOME: "1" });
    try {
      await undercharge("grounding-check", 1);
      expect.unreachable("Expected ProofGateError when chargedCount < count");
    } catch (error) {
      expect(error).toBeInstanceOf(ProofGateError);
      expect((error as ProofGateError).code).toBe("APIFY_CHARGE_UNDERCHARGED");
      expect((error as ProofGateError).statusCode).toBe(402);
    }

    // 4. eventChargeLimitReached: true -> 402 and no pushData
    const limitSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async () => ({ eventChargeLimitReached: true, chargedCount: 0 }),
      },
    };
    const limitCharge = createApifyChargeEvent(limitSdk, { APIFY_IS_AT_HOME: "1" });
    const pushed: ProofGateReceiptV1[] = [];
    await expect(
      runSingleActorMode({
        input: {
          tool: "verify_claim_grounding",
          arguments: {
            sources: [{ id: "s1", text: "Charge limit test." }],
            claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote: "Charge limit" }],
          },
        },
        chargeEvent: limitCharge,
        pushData: (item) => {
          pushed.push(item);
        },
      }),
    ).rejects.toThrow(ProofGateError);
    expect(pushed.length).toBe(0);

    // 4b. Final budget unit: eventChargeLimitReached: true WITH chargedCount: 1 succeeds and delivers paid receipt
    const finalUnitSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async () => ({ eventChargeLimitReached: true, chargedCount: 1 }),
      },
    };
    const finalUnitCharge = createApifyChargeEvent(finalUnitSdk, { APIFY_IS_AT_HOME: "1" });
    const finalPushed: ProofGateReceiptV1[] = [];
    const finalReceipt = await runSingleActorMode({
      input: {
        tool: "verify_claim_grounding",
        arguments: {
          sources: [{ id: "s1", text: "Final budget unit." }],
          claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote: "Final budget unit." }],
        },
      },
      chargeEvent: finalUnitCharge,
      pushData: (item) => {
        finalPushed.push(item);
      },
    });
    expect(finalReceipt.status).toBe("pass");
    expect(finalPushed.length).toBe(1);

    // 4c. Missing/non-numeric chargedCount fails closed with 402 APIFY_CHARGE_UNCONFIRMED
    const missingCountSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async () => ({ eventChargeLimitReached: false }),
      },
    };
    const missingCountCharge = createApifyChargeEvent(missingCountSdk, { APIFY_IS_AT_HOME: "1" });
    try {
      await missingCountCharge("grounding-check", 1);
      expect.unreachable("Expected ProofGateError when chargedCount is missing");
    } catch (error) {
      expect(error).toBeInstanceOf(ProofGateError);
      expect((error as ProofGateError).code).toBe("APIFY_CHARGE_UNCONFIRMED");
      expect((error as ProofGateError).statusCode).toBe(402);
    }

    // 5. Missing SDK in production or without PROOFGATE_APIFY_OFFLINE_DEV=1 fails closed
    await expect(
      startActorEntrypoint({ loadSdk: async () => null, env: { ACTOR_WEB_SERVER_PORT: "4321" } }),
    ).rejects.toThrow(/failing closed/i);
    await expect(
      startActorEntrypoint({ loadSdk: async () => null, env: {} }),
    ).rejects.toThrow(/PROOFGATE_APIFY_OFFLINE_DEV=1/);
  });

  test("triggers ZERO charges on SSRF and OperationalFetchError in single-run mode", async () => {
    const charges: Array<{ eventName: ApifyPpeEventName; count: number }> = [];
    const pushed: ProofGateReceiptV1[] = [];

    await expect(
      runSingleActorMode({
        input: {
          tool: "verify_hreflang_live",
          arguments: { urls: ["http://127.0.0.1/en"] },
        },
        chargeEvent: (eventName, count) => {
          charges.push({ eventName, count });
        },
        pushData: (item) => {
          pushed.push(item);
        },
      }),
    ).rejects.toThrow(SsrfBlockedError);

    await expect(
      runSingleActorMode({
        input: {
          tool: "verify_web_release",
          arguments: { url: "https://down.example/page" },
        },
        fetchImpl: async () => {
          throw new Error("socket hang up");
        },
        chargeEvent: (eventName, count) => {
          charges.push({ eventName, count });
        },
        pushData: (item) => {
          pushed.push(item);
        },
      }),
    ).rejects.toThrow(OperationalFetchError);

    expect(charges).toEqual([]);
    expect(pushed).toEqual([]);
  });
});
