import { describe, expect, test } from "bun:test";
import {
  InvalidInputError,
  verifyClaimGrounding,
  verifyReceiptHash,
} from "../packages/core/src/index.ts";

describe("claim source IDs", () => {
  test("rejects duplicate source IDs before either source can win", async () => {
    const sources = [
      { id: "minutes", text: "Vote postponed" },
      { id: "minutes", text: "Vote approved" },
    ];
    for (const ordered of [sources, [...sources].reverse()]) {
      const input = {
        sources: ordered,
        claims: [{ claim_id: "c1", source_id: "minutes", verbatim_quote: "Vote approved" }],
      };
      try {
        await verifyClaimGrounding(input);
        expect.unreachable("Expected InvalidInputError for duplicate sources");
      } catch (error) {
        expect(error).toBeInstanceOf(InvalidInputError);
        expect((error as InvalidInputError).statusCode).toBe(400);
        expect((error as InvalidInputError).message).toBe("sources[1].id duplicates an earlier source ID");
      }
    }
  });

  test("preserves exact source ID matching across case and whitespace", async () => {
    const sources = [
      { id: "minutes", text: "Vote approved" },
      { id: "Minutes", text: "Budget postponed" },
      { id: "minutes ", text: "Meeting adjourned" },
    ];
    const receipt = await verifyClaimGrounding({
      sources,
      claims: sources.map(({ id, text }, i) => ({ claim_id: `c${i}`, source_id: id, verbatim_quote: text })),
    });
    expect(receipt.status).toBe("pass");
    expect(receipt.findings).toEqual([]);
    expect(await verifyReceiptHash(receipt)).toBe(true);
  });
});
