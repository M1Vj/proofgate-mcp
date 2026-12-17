import { describe, expect, test } from "bun:test";
import { verifyClaimGrounding, verifyReceiptHash } from "../packages/core/src/index.ts";

describe("unknown-source finding IDs", () => {
  const claims = [
    { claim_id: "alpha:west", source_id: "minutes", verbatim_quote: "Vote approved" },
    { claim_id: "alpha", source_id: "west:minutes", verbatim_quote: "Budget postponed" },
  ];

  test("attributes each resolution to its own claim when colons occur in IDs", async () => {
    const before = await verifyClaimGrounding({ sources: [], claims });
    expect(before.findings).toHaveLength(2);
    const byLocator = new Map(before.findings.map(({ locator, id }) => [locator, id]));
    const first = byLocator.get("claim:alpha:west")!;
    const second = byLocator.get("claim:alpha")!;
    expect(first).not.toBe(second);

    for (const [i, resolved, open] of [[0, first, second], [1, second, first]] as const) {
      const claim = claims[i]!;
      const after = await verifyClaimGrounding({
        sources: [{ id: claim.source_id, text: claim.verbatim_quote }],
        claims,
        baseline_receipt: before,
      });
      expect(after.findings).toHaveLength(1);
      expect(after.diff_vs_baseline).toEqual({ new: [], open: [open], resolved: [resolved] });
      expect(await verifyReceiptHash(after)).toBe(true);
    }
    expect(await verifyReceiptHash(before)).toBe(true);
  });

  test("keeps ordinary legacy IDs and explicitly transitions an old ambiguous baseline", async () => {
    const ordinary = await verifyClaimGrounding({
      sources: [],
      claims: [{ claim_id: "normal", source_id: "minutes", verbatim_quote: "Vote approved" }],
    });
    expect(ordinary.findings.map(({ id }) => id)).toEqual(["UNKNOWN_SOURCE_ID:normal:minutes"]);

    const legacy = "UNKNOWN_SOURCE_ID:alpha:west:minutes";
    const after = await verifyClaimGrounding({ sources: [], claims, baseline_finding_ids: [legacy] });
    expect(after.diff_vs_baseline).toEqual({
      new: after.findings.map(({ id }) => id).sort(),
      open: [],
      resolved: [legacy],
    });
    expect(await verifyReceiptHash(after)).toBe(true);
  });
});
