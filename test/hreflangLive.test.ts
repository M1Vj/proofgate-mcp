import { describe, expect, test } from "bun:test";
import {
  InputValidationError,
  InvalidInputError,
  OperationalFetchError,
  TOOL_DEFINITIONS,
  validateHreflangLiveInput,
  verifyHreflangLive,
  verifyReceiptHash,
  type FetchLike,
} from "../packages/core/src/index.ts";

const EN_HTML = `<!doctype html><html><head>
  <link rel="alternate" hreflang="en-US" href="https://shop.example/en-us/widget" />
  <link rel="alternate" hreflang="es-MX" href="https://shop.example/es-mx/widget" />
  <link rel="alternate" hreflang="x-default" href="https://shop.example/en-us/widget" />
</head><body>EN</body></html>`;

const ES_HTML = `<!doctype html><html><head>
  <link rel="alternate" hreflang="en-US" href="https://shop.example/en-us/widget" />
  <link rel="alternate" hreflang="es-MX" href="https://shop.example/es-mx/widget" />
  <link rel="alternate" hreflang="x-default" href="https://shop.example/en-us/widget" />
</head><body>ES</body></html>`;

describe("verify_hreflang_live", () => {
  test("URL-list discovery agrees with the runtime nonblank shape check", () => {
    const tool = TOOL_DEFINITIONS.find(({ name }) => name === "verify_hreflang_live");
    const schema = tool?.inputSchema as { properties: { urls: { items: { type: string; pattern: string } } } };
    const item = schema.properties.urls.items;
    expect(item).toEqual({ type: "string", pattern: "\\S" });
    const hasNonblank = new RegExp(item.pattern);
    for (const value of ["", " \t\r\n ", "\u00a0", "\ufeff", "\u2028\u2029"]) {
      expect(hasNonblank.test(value)).toBe(false);
      expect(() => validateHreflangLiveInput({ urls: [value] })).toThrow("urls[0] must be a non-empty string");
    }
    for (const value of ["https://fixture.example/", " \t https://fixture.example/ \n", "\u0085", "\u180e", "\u200b"]) {
      expect(hasNonblank.test(value)).toBe(true);
      // This checks only the input shape, not whether this string is a usable URL.
      expect(() => validateHreflangLiveInput({ urls: [value] })).not.toThrow();
    }
  });

  test("Healthy -> Targeted Fault -> Restored across cluster", async () => {
    const enUrl = "https://shop.example/en-us/widget";
    const esUrl = "https://shop.example/es-mx/widget";

    // 1. Healthy
    const healthy = await verifyHreflangLive({
      pages: [
        { url: enUrl, html: EN_HTML },
        { url: esUrl, html: ES_HTML },
      ],
    });

    expect(healthy.status).toBe("pass");
    expect(healthy.findings).toEqual([]);
    expect(await verifyReceiptHash(healthy)).toBe(true);

    // 2. Targeted Fault (invalid BCP-47 tag en_US + missing reciprocal link on ES + missing self-ref on ES)
    const brokenEsHtml = `<!doctype html><html><head>
      <link rel="alternate" hreflang="en_US" href="https://shop.example/en-us/widget" />
    </head><body>ES</body></html>`;

    const faulted = await verifyHreflangLive({
      pages: [
        { url: enUrl, html: EN_HTML },
        { url: esUrl, html: brokenEsHtml },
      ],
      baseline_receipt: healthy,
    });

    expect(faulted.status).toBe("fail");
    const faultIds = faulted.findings.map((f) => f.id);
    expect(faultIds).toContain(`HREFLANG_INVALID_BCP47:${esUrl}:en_US`);
    expect(faultIds).toContain(`HREFLANG_MISSING_SELF_REF:${esUrl}`);
    expect(faultIds).toContain(`HREFLANG_MISSING_RECIPROCAL:${enUrl}->${esUrl}`);
    expect(faulted.diff_vs_baseline?.new).toEqual([...faultIds].sort());

    // 3. Restored
    const restored = await verifyHreflangLive({
      pages: [
        { url: enUrl, html: EN_HTML },
        { url: esUrl, html: ES_HTML },
      ],
      baseline_receipt: faulted,
    });

    expect(restored.status).toBe("pass");
    expect(restored.findings).toEqual([]);
    expect(restored.diff_vs_baseline).toEqual({
      new: [],
      open: [],
      resolved: [...faultIds].sort(),
    });
    expect(await verifyReceiptHash(restored)).toBe(true);
  });

  test("supports live URLs via fetchImpl, emits x-default advisory, and enforces 25-URL cap", async () => {
    const fetchImpl: FetchLike = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://docs.example/en") {
        return new Response(
          `<html><head><link rel="alternate" hreflang="en" href="https://docs.example/en" /><link rel="alternate" hreflang="fr" href="https://docs.example/fr" /></head></html>`,
          { status: 200 },
        );
      }
      return new Response(
        `<html><head><link rel="alternate" hreflang="en" href="https://docs.example/en" /><link rel="alternate" hreflang="fr" href="https://docs.example/fr" /></head></html>`,
        { status: 200 },
      );
    };

    const live = await verifyHreflangLive(
      { urls: ["https://docs.example/en", "https://docs.example/fr"] },
      { fetchImpl },
    );

    expect(live.status).toBe("pass");
    expect(live.findings.map((f) => f.id)).toEqual(["HREFLANG_MISSING_X_DEFAULT"]);

    const tooMany = Array.from({ length: 26 }, (_, i) => `https://docs.example/p-${i}`);
    await expect(verifyHreflangLive({ urls: tooMany }, { fetchImpl })).rejects.toThrow(
      InputValidationError,
    );
  });

  test("binds target_hash and receipt_sha256 to page HTML digests even for same-length documents at same timestamp", async () => {
    const fixedTs = "2026-12-07T00:00:00.000Z";
    const enUrl = "https://shop.example/en-us/widget";
    const esUrl = "https://shop.example/es-mx/widget";

    const enHtmlVariantA = EN_HTML.replace("<body>EN</body>", "<body>V1</body>");
    const enHtmlVariantB = EN_HTML.replace("<body>EN</body>", "<body>V2</body>");
    expect(enHtmlVariantA.length).toBe(enHtmlVariantB.length);

    const receiptA = await verifyHreflangLive({
      timestamp_utc: fixedTs,
      pages: [
        { url: enUrl, html: enHtmlVariantA },
        { url: esUrl, html: ES_HTML },
      ],
    });
    const receiptB = await verifyHreflangLive({
      timestamp_utc: fixedTs,
      pages: [
        { url: enUrl, html: enHtmlVariantB },
        { url: esUrl, html: ES_HTML },
      ],
    });

    expect(receiptA.diff_vs_baseline).toBeNull();
    expect(receiptA.target_hash).not.toBe(receiptB.target_hash);
    expect(receiptA.receipt_sha256).not.toBe(receiptB.receipt_sha256);
    expect(await verifyReceiptHash(receiptA)).toBe(true);
    expect(await verifyReceiptHash(receiptB)).toBe(true);
  });

  test("rejects duplicate normalized URLs with InvalidInputError, keeps reordered fixtures identical, and binds response headers into hashes", async () => {
    const fixedTs = "2026-12-07T00:00:00.000Z";
    const enUrl = "https://shop.example/en-us/widget";
    const esUrl = "https://shop.example/es-mx/widget";

    // 1. Duplicate normalized offline URLs (case + hash difference) MUST throw InvalidInputError
    await expect(
      verifyHreflangLive({
        pages: [
          { url: "https://shop.example/en-us/widget", html: EN_HTML },
          { url: "https://SHOP.EXAMPLE/en-us/widget#section", html: ES_HTML },
        ],
      }),
    ).rejects.toThrow(InvalidInputError);

    // 2. Duplicate normalized live URLs MUST throw InvalidInputError
    await expect(
      verifyHreflangLive({
        urls: [
          "https://shop.example/en-us/widget",
          "https://SHOP.EXAMPLE/en-us/widget#top",
        ],
      }),
    ).rejects.toThrow(InvalidInputError);

    // 3. Reordered valid offline fixtures produce identical verdicts, target_hash, and receipt_sha256
    const orderAB = await verifyHreflangLive({
      timestamp_utc: fixedTs,
      pages: [
        {
          url: enUrl,
          html: EN_HTML,
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        },
        {
          url: esUrl,
          html: ES_HTML,
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        },
      ],
    });
    const orderBA = await verifyHreflangLive({
      timestamp_utc: fixedTs,
      pages: [
        {
          url: esUrl,
          html: ES_HTML,
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        },
        {
          url: enUrl,
          html: EN_HTML,
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        },
      ],
    });

    expect(orderAB.status).toBe(orderBA.status);
    expect(orderAB.findings).toEqual(orderBA.findings);
    expect(orderAB.target_hash).toBe(orderBA.target_hash);
    expect(orderAB.receipt_sha256).toBe(orderBA.receipt_sha256);

    // 4. Mutating response headers (x-robots-tag / link / content-type / status) changes target_hash + receipt_sha256
    const mutatedHeaders = await verifyHreflangLive({
      timestamp_utc: fixedTs,
      pages: [
        {
          url: enUrl,
          html: EN_HTML,
          status: 200,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "X-Robots-Tag": "noindex",
          },
        },
        {
          url: esUrl,
          html: ES_HTML,
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        },
      ],
    });
    expect(mutatedHeaders.target_hash).not.toBe(orderAB.target_hash);
    expect(mutatedHeaders.receipt_sha256).not.toBe(orderAB.receipt_sha256);
    expect(await verifyReceiptHash(mutatedHeaders)).toBe(true);

    // 5. Live upstream 503 throws OperationalFetchError (never billable receipt)
    await expect(
      verifyHreflangLive(
        { urls: [enUrl] },
        {
          fetchImpl: async () => new Response("Service Unavailable", { status: 503 }),
        },
      ),
    ).rejects.toThrow(OperationalFetchError);
  });
});
