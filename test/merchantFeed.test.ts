import { describe, expect, test } from "bun:test";
import {
  InputValidationError,
  InvalidInputError,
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

  test("rejects an unterminated quoted final field without rejecting quoted TSV", async () => {
    const row =
      'sku-1\tCanvas Backpack\t"Durable\tpack\nwith ""extra"" storage"\thttps://store.example/p/sku-1\thttps://cdn.store.example/sku-1.jpg\tin_stock\t"49.99 USD';
    const unterminated = [HEADER, row].join("\n");
    await expect(verifyMerchantFeed({ tsv_content: unterminated })).rejects.toThrow(
      InvalidInputError,
    );

    const repaired = await verifyMerchantFeed({ tsv_content: unterminated + '"' });
    expect(repaired.status).toBe("pass");
    expect(repaired.findings).toEqual([]);
  });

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

  test("does not join text outside a closing quote in a scalar price", async () => {
    for (const price of ['"49"9.99 USD', '"49" 9.99 USD', '"49.99 USD"  x', '""49.99 USD']) {
      try {
        await verifyMerchantFeed({
          tsv_content: HEALTHY_TSV.replace("49.99 USD", price),
        });
        expect.unreachable(`Expected malformed quoted price ${price} to be rejected`);
      } catch (error) {
        expect(error).toBeInstanceOf(InvalidInputError);
        expect((error as Error).message).toBe("Unexpected text after a quoted TSV price field");
      }
    }

    for (const price of ['"49.99 USD"', '"49.99 USD"  ', '"49.99 USD"\u00A0']) {
      const receipt = await verifyMerchantFeed({
        tsv_content: HEALTHY_TSV.replace("49.99 USD", price),
      });
      expect(receipt.status).toBe("pass");
      expect(receipt.findings).toEqual([]);
    }

    const nonFinalHeader = 'id\ttitle\tdescription\t" price "\tlink\timage_link\tavailability';
    const nonFinalBad = [
      nonFinalHeader,
      'sku-1\tCanvas Backpack\tDurable pack\t"49"9.99 USD\thttps://store.example/p/sku-1\thttps://cdn.store.example/sku-1.jpg\tin_stock',
    ].join("\r\n");
    await expect(verifyMerchantFeed({ tsv_content: nonFinalBad })).rejects.toThrow(
      InvalidInputError,
    );
    const nonFinalGood = [
      nonFinalHeader,
      'sku-1\tCanvas Backpack\tDurable pack\t"49.99 USD"  \thttps://store.example/p/sku-1\thttps://cdn.store.example/sku-1.jpg\tin_stock',
    ].join("\r\n");
    const nonFinalReceipt = await verifyMerchantFeed({ tsv_content: nonFinalGood });
    expect(nonFinalReceipt.status).toBe("pass");
    expect(nonFinalReceipt.findings).toEqual([]);

    const crlfPadded = HEALTHY_TSV.replace("49.99 USD", '"49.99 USD"  ').replaceAll("\n", "\r\n");
    const crlfReceipt = await verifyMerchantFeed({ tsv_content: crlfPadded });
    expect(crlfReceipt.status).toBe("pass");
    expect(crlfReceipt.findings).toEqual([]);

    const tsv = HEALTHY_TSV.split("\n").slice(0, 2).join("\n");
    await expect(verifyMerchantFeed({
      tsv_content: tsv.replace("49.99 USD", '"49.99 USD""'),
    })).rejects.toThrow("TSV feed ends inside a quoted field");
    const escapedAtEnd = await verifyMerchantFeed({
      tsv_content: tsv.replace("49.99 USD", '"49.99 USD"""'),
    });
    expect(escapedAtEnd.findings.map(({ id }) => id)).toEqual(["INVALID_PRICE:row-2"]);
  });

  test("distinguishes missing column coverage from a repaired or still invalid value", async () => {
    const timestamp = "2026-03-01T08:00:00.000Z";
    const invalid = HEALTHY_TSV.replace("in_stock", "available");
    const missing = HEALTHY_TSV.replace("availability\t", "").replace("in_stock\t", "").replace("preorder\t", "");
    const prior = await verifyMerchantFeed({ tsv_content: invalid });
    const id = "INVALID_AVAILABILITY:row-2";
    const missingId = "MISSING_REQUIRED_HEADER:availability";
    expect(prior.findings.map((f) => f.id)).toEqual([id]);

    for (const baseline of [{ baseline_receipt: prior }, { baseline_finding_ids: [id] }]) {
      const unchanged = await verifyMerchantFeed({ tsv_content: invalid, ...baseline });
      expect(unchanged.diff_vs_baseline).toEqual({ new: [], open: [id], resolved: [] });
      const fixed = await verifyMerchantFeed({ tsv_content: HEALTHY_TSV, ...baseline });
      expect(fixed.diff_vs_baseline).toEqual({ new: [], open: [], resolved: [id] });
      const incomplete = await verifyMerchantFeed({ tsv_content: missing, timestamp_utc: timestamp, ...baseline });
      expect(incomplete.findings.map((f) => f.id)).toEqual([missingId]);
      expect(incomplete.diff_vs_baseline).toBeNull();
      expect(incomplete.timestamp_utc).toBe(timestamp);
      expect(incomplete.not_tested.find((n) => n.item === "Baseline comparison")?.reason)
        .toMatch(/missing.*last comparable receipt/i);
      expect(await verifyReceiptHash(incomplete)).toBe(true);
    }

    const partial = await verifyMerchantFeed({ tsv_content: missing.replace("49.99 USD", "bad") });
    expect(partial.findings.map((f) => f.id)).toEqual(["INVALID_PRICE:row-2", missingId]);
    expect(partial.not_tested.some((n) => n.item === "Baseline comparison")).toBe(false);
    for (const baseline of [{ baseline_receipt: partial }, { baseline_finding_ids: [missingId] }]) {
      const restored = await verifyMerchantFeed({ tsv_content: HEALTHY_TSV, timestamp_utc: timestamp, ...baseline });
      expect(restored.status).toBe("pass");
      expect(restored.timestamp_utc).toBe(timestamp);
      expect(restored.diff_vs_baseline).toBeNull();
      expect(restored.not_tested.find((n) => n.item === "Baseline comparison")?.reason)
        .toMatch(/baseline.*missing.*last comparable receipt/i);
      expect(await verifyReceiptHash(restored)).toBe(true);
    }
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

  test("does not use an ambiguous receipt as a comparison baseline after header repair", async () => {
    const timestamp = "2026-03-01T08:00:00.000Z";
    const priceId = "INVALID_PRICE:row-2";
    const repairedTsv = HEALTHY_TSV.replace("49.99 USD", "bad-price");
    const comparable = await verifyMerchantFeed({ tsv_content: repairedTsv });
    const ambiguous = await verifyMerchantFeed({
      tsv_content: repairedTsv.split("\n")
        .map((row) => row + "\t" + row.split("\t").at(-1))
        .join("\n"),
    });
    expect(ambiguous.findings.map(({ id }) => id)).toEqual(["DUPLICATE_REQUIRED_HEADER:price"]);
    expect(ambiguous.diff_vs_baseline).toBeNull();

    const receipts = [
      await verifyMerchantFeed({ tsv_content: repairedTsv, timestamp_utc: timestamp, baseline_receipt: ambiguous }),
      await verifyMerchantFeed({ tsv_content: repairedTsv, timestamp_utc: timestamp, baseline_receipt: comparable }),
      await verifyMerchantFeed({ tsv_content: repairedTsv, timestamp_utc: timestamp, baseline_receipt: ambiguous, baseline_finding_ids: [priceId] }),
      await verifyMerchantFeed({ tsv_content: repairedTsv, timestamp_utc: timestamp, baseline_receipt: ambiguous, baseline_finding_ids: [] }),
      await verifyMerchantFeed({ tsv_content: repairedTsv, timestamp_utc: timestamp, baseline_finding_ids: ["DUPLICATE_REQUIRED_HEADER:price"] }),
    ] as const;
    for (const receipt of receipts) {
      expect(receipt.findings.map(({ id }) => id)).toEqual([priceId]);
      expect(receipt.summary).toContain("2 product row(s)");
      expect(receipt.timestamp_utc).toBe(timestamp);
      expect(await verifyReceiptHash(receipt)).toBe(true);
    }
    for (const receipt of [receipts[0], receipts[4]]) {
      expect(receipt.diff_vs_baseline).toBeNull();
      expect(receipt.not_tested).toContainEqual({
        item: "Baseline comparison",
        reason: "The baseline skipped row checks because a required header was repeated. Use the last comparable receipt.",
      });
    }
    for (const receipt of receipts.slice(1, 3)) {
      expect(receipt.diff_vs_baseline).toEqual({ new: [], open: [priceId], resolved: [] });
    }
    expect(receipts[3].diff_vs_baseline).toEqual({ new: [priceId], open: [], resolved: [] });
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
    const atCap = hugeLines.slice(0, -1).join("\n");
    const blank = await verifyMerchantFeed({ tsv_content: atCap + "\n\n", sample_head_checks: 0 });
    expect(blank.status).toBe("pass");
    expect(blank.summary).toContain("across 5000 product row(s)");
    await expect(
      verifyMerchantFeed({ tsv_content: atCap + "\n" + "\t".repeat(6) + "\n", sample_head_checks: 0 }),
    ).rejects.toThrow("Merchant feed exceeds maximum cap of 5000 rows (received 5001)");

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

  test("reports missing values in a tab-delimited empty final product record", async () => {
    const oneProduct = HEALTHY_TSV.split("\n").slice(0, 2).join("\n");
    const expected = HEADER.split("\t")
      .map((column) => "MISSING_REQUIRED_VALUE:row-3:" + column)
      .sort();
    for (const suffix of ["", "\n"]) {
      const receipt = await verifyMerchantFeed({
        tsv_content: oneProduct + "\n" + "\t".repeat(6) + suffix,
        sample_head_checks: 0,
      });
      expect(receipt.status).toBe("fail");
      expect(receipt.summary).toContain("across 2 product row(s)");
      expect(receipt.findings.map(({ id }) => id)).toEqual(expected);
    }
  });

  test("checks width of a short delimited empty record but ignores blank lines", async () => {
    const lines = HEALTHY_TSV.split("\n").slice(0, 2);
    const blank = await verifyMerchantFeed({
      tsv_content: ["\t".repeat(6), ...lines, "", ""].join("\n"),
      sample_head_checks: 0,
    });
    expect(blank.status).toBe("pass");
    expect(blank.summary).toContain("across 1 product row(s)");
    expect(blank.findings).toEqual([]);

    const short = await verifyMerchantFeed({
      tsv_content: [...lines, "\t", ""].join("\n"),
      sample_head_checks: 0,
    });
    expect(short.status).toBe("fail");
    expect(short.summary).toContain("across 2 product row(s)");
    expect(short.findings.map(({ id }) => id)).toEqual([
      "FIELD_COUNT_MISMATCH:row-3",
      ...HEADER.split("\t").map((column) => "MISSING_REQUIRED_VALUE:row-3:" + column),
    ].sort());
  });
});
