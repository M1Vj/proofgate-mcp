import { describe, expect, test } from "bun:test";
import {
  InputValidationError,
  SsrfBlockedError,
  verifyMerchantFeed,
  verifyReceiptHash,
  type FetchLike,
} from "../packages/core/src/index.ts";

const HEADER = "id\ttitle\tdescription\tlink\timage_link\tavailability\tprice";
const HEALTHY_TSV = [
  HEADER,
  "sku-1\tCanvas Backpack\tDurable everyday pack\thttps://store.example/p/sku-1\thttps://cdn.store.example/sku-1.jpg\tin_stock\t49.99 USD",
  "sku-2\tSteel Bottle\tInsulated 750ml bottle\thttps://store.example/p/sku-2\thttps://cdn.store.example/sku-2.jpg\tpreorder\t24.00 USD",
].join("\n");

describe("verify_merchant_feed", () => {
  test("Healthy -> Targeted Fault -> Restored with baseline diff", async () => {
    // 1. Healthy
    const healthy = await verifyMerchantFeed({
      tsv_content: HEALTHY_TSV,
    });

    expect(healthy.status).toBe("pass");
    expect(healthy.findings).toEqual([]);
    expect(await verifyReceiptHash(healthy)).toBe(true);

    // 2. Targeted Fault (duplicate ID + bad price + bad availability + insecure http link)
    const faultedTsv = [
      HEADER,
      "sku-1\tCanvas Backpack\tDurable everyday pack\thttps://store.example/p/sku-1\thttps://cdn.store.example/sku-1.jpg\tin_stock\t49.99 USD",
      "sku-1\tSteel Bottle\tInsulated 750ml bottle\thttp://store.example/p/sku-2\thttps://cdn.store.example/sku-2.jpg\tavailable\t$24.00",
    ].join("\n");

    const faulted = await verifyMerchantFeed({
      tsv_content: faultedTsv,
      baseline_receipt: healthy,
    });

    expect(faulted.status).toBe("fail");
    const faultIds = faulted.findings.map((f) => f.id);
    expect(faultIds).toEqual([
      "DUPLICATE_ID:row-3:sku-1",
      "INVALID_AVAILABILITY:row-3",
      "INVALID_HTTPS_URL:row-3:link",
      "INVALID_PRICE:row-3",
    ]);
    expect(faulted.diff_vs_baseline?.new).toEqual(faultIds);

    // 3. Restored
    const restored = await verifyMerchantFeed({
      tsv_content: HEALTHY_TSV,
      baseline_receipt: faulted,
    });

    expect(restored.status).toBe("pass");
    expect(restored.findings).toEqual([]);
    expect(restored.diff_vs_baseline).toEqual({
      new: [],
      open: [],
      resolved: faultIds,
    });
    expect(await verifyReceiptHash(restored)).toBe(true);
  });

  test("rejects a repeated required header without comparing or checking ambiguous values", async () => {
    const timestamp = "2026-03-01T08:00:00.000Z";
    const structuralRows = HEALTHY_TSV.split("\n");
    const prior = await verifyMerchantFeed({
      tsv_content: HEALTHY_TSV.replace("49.99 USD", "bad-price"),
      timestamp_utc: timestamp,
    });
    const receipt = await verifyMerchantFeed(
      {
        tsv_content: [HEADER + "\t\" price \"\tprice", structuralRows[1]].join("\n"),
        sample_head_checks: 1,
        baseline_receipt: prior,
        timestamp_utc: timestamp,
      },
      {
        fetchImpl: async () => {
          throw new Error("ambiguous TSV must not sample product links");
        },
        resolveHostIps: async () => {
          throw new Error("ambiguous TSV must not resolve a product host");
        },
      },
    );

    expect(receipt.status).toBe("fail");
    expect(receipt.findings.map((finding) => finding.id)).toEqual([
      "DUPLICATE_REQUIRED_HEADER:price",
      "FIELD_COUNT_MISMATCH:row-2",
    ]);
    expect(receipt.diff_vs_baseline).toBeNull();
    expect(receipt.timestamp_utc).toBe(timestamp);
    expect(receipt.not_tested.map((item) => item.item)).toContain("Product row values");
    expect(receipt.not_tested.map((item) => item.item)).toContain("Baseline comparison");
    expect(receipt.not_tested.map((item) => item.reason).join(" ")).toContain(
      "skipped 1 requested product HEAD",
    );
    expect(await verifyReceiptHash(receipt)).toBe(true);
  });

  test("retains missing and empty-row errors and does not reject repeated optional headers", async () => {
    const incomplete = await verifyMerchantFeed({
      tsv_content: "id\tprice\tprice",
      baseline_finding_ids: ["INVALID_PRICE:row-2"],
    });
    expect(incomplete.findings.map((finding) => finding.id)).toContain("EMPTY_FEED_ROWS");
    expect(incomplete.findings.map((finding) => finding.id)).toContain(
      "MISSING_REQUIRED_HEADER:title",
    );
    expect(incomplete.diff_vs_baseline).toBeNull();

    const optionalRepeat = HEALTHY_TSV.split("\n")
      .map((row, index) => row + (index ? "\tblue\tred" : "\tcolor\tcolor"))
      .join("\n");
    const healthy = await verifyMerchantFeed({ tsv_content: optionalRepeat });
    expect(healthy.status).toBe("pass");
    expect(healthy.findings).toEqual([]);
  });

  test("supports live feed_url and bounded sample_head_checks, enforcing 5,000-row and 10-HEAD caps", async () => {
    const fetchImpl: FetchLike = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://store.example/feed.tsv") {
        return new Response(HEALTHY_TSV, { status: 200 });
      }
      if (init?.method === "HEAD" && url === "https://store.example/p/sku-1") {
        return new Response(null, { status: 200 });
      }
      if (init?.method === "HEAD" && url === "https://store.example/p/sku-2") {
        return new Response(null, { status: 404 });
      }
      return new Response(null, { status: 404 });
    };

    const receipt = await verifyMerchantFeed(
      {
        feed_url: "https://store.example/feed.tsv",
        sample_head_checks: 2,
      },
      { fetchImpl },
    );

    expect(receipt.status).toBe("fail");
    expect(receipt.findings.map((f) => f.id)).toEqual([
      "SAMPLE_LINK_UNREACHABLE:https://store.example/p/sku-2",
    ]);
    expect(await verifyReceiptHash(receipt)).toBe(true);

    // Reject > 10 sample_head_checks
    await expect(
      verifyMerchantFeed({ tsv_content: HEALTHY_TSV, sample_head_checks: 11 }),
    ).rejects.toThrow(InputValidationError);

    // Reject > 5,000 rows
    const hugeLines = [HEADER];
    for (let i = 0; i < 5001; i++) {
      hugeLines.push(
        `sku-${i}\tItem ${i}\tDesc\thttps://store.example/p/${i}\thttps://cdn.store.example/${i}.jpg\tin_stock\t10.00 USD`,
      );
    }
    await expect(verifyMerchantFeed({ tsv_content: hugeLines.join("\n") })).rejects.toThrow(
      InputValidationError,
    );
  });

  test("rethrows SsrfBlockedError (403) when sample_head_checks hits an SSRF redirect", async () => {
    const fetchImpl: FetchLike = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (init?.method === "HEAD" && url === "https://store.example/p/sku-1") {
        return new Response(null, {
          status: 302,
          headers: { Location: "http://169.254.169.254/latest/meta-data/" },
        });
      }
      return new Response(null, { status: 200 });
    };

    try {
      await verifyMerchantFeed(
        {
          tsv_content: HEALTHY_TSV,
          sample_head_checks: 1,
        },
        { fetchImpl },
      );
      expect.unreachable("Expected SsrfBlockedError during sample_head_checks");
    } catch (error) {
      expect(error).toBeInstanceOf(SsrfBlockedError);
      expect((error as SsrfBlockedError).statusCode).toBe(403);
    }
  });
});
