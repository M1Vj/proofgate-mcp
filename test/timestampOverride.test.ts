import { describe, expect, test } from "bun:test";
import {
  InvalidInputError,
  verifyClaimGrounding,
  verifyReceiptHash,
} from "../packages/core/src/index.ts";

describe("UTC receipt timestamp overrides", () => {
  test("validates UTC override calendar dates without rewriting the input", async () => {
    const input = {
      sources: [{ id: "fixture", text: "Offline proof" }],
      claims: [{ claim_id: "c1", source_id: "fixture", verbatim_quote: "proof" }],
    };
    const invalid = [
      "not-a-date",
      "2026-02-30T00:00:00.000Z",
      "1900-02-29T00:00:00Z",
      "2026-04-31T00:00:00Z",
      "2026-00-01T00:00:00Z",
      "2026-12-00T00:00:00Z",
      "2026-12-17T00:00:00",
      "2026-12-17T00:00:00+08:00",
      "2026-12-17T00:00:00-00:00",
      "2026-12-17T24:00:00Z",
      "2026-12-17T00:00:60Z",
      "2026-12-17T00:00:00Z\n",
    ];
    for (const timestamp_utc of invalid) {
      await expect(verifyClaimGrounding({ ...input, timestamp_utc })).rejects.toThrow(InvalidInputError);
    }

    for (const timestamp_utc of ["2000-02-29T00:00:00Z", "2026-12-17T01:02:03.004+00:00"]) {
      const receipt = await verifyClaimGrounding({ ...input, timestamp_utc });
      expect(receipt.status).toBe("pass");
      expect(receipt.timestamp_utc).toBe(timestamp_utc);
      expect(await verifyReceiptHash(receipt)).toBe(true);
    }
    const current = await verifyClaimGrounding(input);
    expect(current.status).toBe("pass");
    expect(current.timestamp_utc).toBe(new Date(current.timestamp_utc).toISOString());
    expect(await verifyReceiptHash(current)).toBe(true);
  });
});
