import { describe, expect, test } from "bun:test";
import {
  InvalidInputError,
  verifyClaimGrounding,
  verifyReceiptHash,
} from "../packages/core/src/index.ts";

const sources = [{ id: "fixture", text: "A genuine quote." }];

describe("effective claim IDs", () => {
  test("rejects effective ID duplicates after trimming or positional defaults", async () => {
    for (const ids of [[" same ", "same"], ["claim-2", undefined], [undefined, "claim-1"], [" ", "claim-1"]]) {
      const claims = ids.map((claim_id) => ({ claim_id, source_id: "fixture", verbatim_quote: "Absent quote" }));
      try {
        await verifyClaimGrounding({ sources, claims });
        expect.unreachable("Expected InvalidInputError for ambiguous claim IDs");
      } catch (error) {
        expect(error).toBeInstanceOf(InvalidInputError);
        expect((error as InvalidInputError).statusCode).toBe(400);
        expect((error as InvalidInputError).message).toBe("claims[1].claim_id duplicates an effective claim ID");
      }
    }
  });

  test("keeps unambiguous normalized IDs and makes resolutions attributable", async () => {
    const claims = [
      { source_id: "fixture", verbatim_quote: "Absent one" },
      { claim_id: " named ", source_id: "fixture", verbatim_quote: "Absent two" },
      { claim_id: " ", source_id: "fixture", verbatim_quote: "Absent three" },
    ];
    const before = await verifyClaimGrounding({ sources, claims });
    expect(before.findings.map(({ id }) => id).sort()).toEqual([
      "FABRICATED_QUOTE:claim-1",
      "FABRICATED_QUOTE:claim-3",
      "FABRICATED_QUOTE:named",
    ]);
    const after = await verifyClaimGrounding({
      sources,
      claims: claims.map((claim, i) => i === 1 ? { ...claim, verbatim_quote: "genuine quote" } : claim),
      baseline_receipt: before,
    });
    expect(after.diff_vs_baseline).toEqual({
      new: [],
      open: ["FABRICATED_QUOTE:claim-1", "FABRICATED_QUOTE:claim-3"],
      resolved: ["FABRICATED_QUOTE:named"],
    });
    expect(await verifyReceiptHash(before)).toBe(true);
    expect(await verifyReceiptHash(after)).toBe(true);
  });
});
