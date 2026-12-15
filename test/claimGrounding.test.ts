import { describe, expect, test } from "bun:test";
import { buildOpenApiSpec } from "../apps/worker/src/index.ts";
import {
  InvalidInputError,
  handleMcpRequest,
  verifyClaimGrounding,
  verifyReceiptHash,
} from "../packages/core/src/index.ts";

const SOURCE_TEXT =
  "Quarterly revenue reached $4.2M in Q3 2026, with 99.95% uptime across three regions.";

describe("verify_claim_grounding", () => {
  test("Healthy -> Targeted Fault -> Restored lifecycle with baseline diff and SHA-256 receipt", async () => {
    const fixedTs = "2026-12-07T00:00:00.000Z";
    const quote = "$4.2M in Q3 2026";
    const offset = SOURCE_TEXT.indexOf(quote);

    // 1. Healthy
    const healthy = await verifyClaimGrounding({
      timestamp_utc: fixedTs,
      sources: [{ id: "q3-report", text: SOURCE_TEXT }],
      claims: [
        {
          claim_id: "rev",
          source_id: "q3-report",
          verbatim_quote: quote,
          expected_offset: offset,
        },
        {
          claim_id: "sla",
          source_id: "q3-report",
          verbatim_quote: "99.95% uptime",
        },
      ],
    });

    expect(healthy.schema_version).toBe("proofgate_receipt_v1");
    expect(healthy.tool).toBe("verify_claim_grounding");
    expect(healthy.status).toBe("pass");
    expect(healthy.findings).toEqual([]);
    expect(healthy.not_tested.length).toBeGreaterThan(0);
    expect(await verifyReceiptHash(healthy)).toBe(true);

    // 2. Targeted Fault (fabricated quote + offset mismatch)
    const faulted = await verifyClaimGrounding({
      timestamp_utc: fixedTs,
      sources: [{ id: "q3-report", text: SOURCE_TEXT }],
      claims: [
        {
          claim_id: "rev",
          source_id: "q3-report",
          verbatim_quote: quote,
          expected_offset: offset + 5,
        },
        {
          claim_id: "sla",
          source_id: "q3-report",
          verbatim_quote: "99.99% uptime",
        },
      ],
      baseline_receipt: healthy,
    });

    expect(faulted.status).toBe("fail");
    expect(faulted.findings.map((f) => f.id)).toEqual([
      "FABRICATED_QUOTE:sla",
      "OFFSET_MISMATCH:rev",
    ]);
    expect(faulted.diff_vs_baseline).toEqual({
      new: ["FABRICATED_QUOTE:sla", "OFFSET_MISMATCH:rev"],
      open: [],
      resolved: [],
    });
    expect(await verifyReceiptHash(faulted)).toBe(true);

    // 3. Restored (diffed against faulted baseline -> both findings resolved)
    const restored = await verifyClaimGrounding({
      timestamp_utc: fixedTs,
      sources: [{ id: "q3-report", text: SOURCE_TEXT }],
      claims: [
        {
          claim_id: "rev",
          source_id: "q3-report",
          verbatim_quote: quote,
          expected_offset: offset,
        },
        {
          claim_id: "sla",
          source_id: "q3-report",
          verbatim_quote: "99.95% uptime",
        },
      ],
      baseline_receipt: faulted,
    });

    expect(restored.status).toBe("pass");
    expect(restored.findings).toEqual([]);
    expect(restored.diff_vs_baseline).toEqual({
      new: [],
      open: [],
      resolved: ["FABRICATED_QUOTE:sla", "OFFSET_MISMATCH:rev"],
    });
    expect(await verifyReceiptHash(restored)).toBe(true);
  });

  test("flags UNKNOWN_SOURCE_ID, EMPTY_QUOTE, and supports whitespace-normalized mode", async () => {
    const messySource = "Alpha   beta\n\tgamma   delta";
    const receipt = await verifyClaimGrounding({
      normalize_whitespace: true,
      sources: [{ id: "doc1", text: messySource }],
      claims: [
        {
          claim_id: "norm-ok",
          source_id: "doc1",
          verbatim_quote: "beta gamma",
          expected_offset: messySource.indexOf("beta"),
        },
        {
          claim_id: "bad-src",
          source_id: "missing-doc",
          verbatim_quote: "Alpha",
        },
        {
          claim_id: "empty",
          source_id: "doc1",
          verbatim_quote: "   ",
        },
      ],
    });

    expect(receipt.status).toBe("fail");
    expect(receipt.findings.map((f) => f.id)).toEqual([
      "EMPTY_QUOTE:empty",
      "UNKNOWN_SOURCE_ID:bad-src:missing-doc",
    ]);
    expect(await verifyReceiptHash(receipt)).toBe(true);
  });

  test("documents original UTF-16 offsets in MCP and OpenAPI without requiring them", async () => {
    const name = "verify_claim_grounding";
    const response = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "tools/list" });
    const { tools } = response?.result as { tools: { name: string; inputSchema: unknown }[] };
    const operation = buildOpenApiSpec("https://discovery.example").paths[`/v1/${name}`] as {
      post: { requestBody: { content: { "application/json": { schema: unknown } } } };
    };
    for (const rawSchema of [
      tools.find((tool) => tool.name === name)?.inputSchema,
      operation.post.requestBody.content["application/json"].schema,
    ]) {
      const schema = rawSchema as {
        properties: { claims: { items: {
          required: string[];
          properties: { expected_offset: unknown };
        } } };
      };
      const claim = schema.properties.claims.items;
      expect(claim.required).toEqual(["source_id", "verbatim_quote"]);
      expect(claim.properties.expected_offset).toEqual({
        type: "integer",
        minimum: 0,
        description:
          "Zero-based UTF-16 code-unit start index of the quote in the original source text, even when whitespace normalization is enabled.",
      });
    }
  });

  test("matches exact and normalized quotes using the original UTF-16 index", async () => {
    for (const [normalize_whitespace, verbatim_quote] of [
      [false, "A\t B"],
      [true, "A B"],
    ] as const) {
      const verify = (expected_offset: number) => verifyClaimGrounding({
        normalize_whitespace,
        sources: [{ id: "doc1", text: "🚀\r\nA\t B" }],
        claims: [{ claim_id: "utf16", source_id: "doc1", verbatim_quote, expected_offset }],
      });
      expect((await verify(4)).findings).toEqual([]);
      for (const wrongOffset of [3, 6]) {
        expect((await verify(wrongOffset)).findings.map((finding) => finding.id))
          .toEqual(["OFFSET_MISMATCH:utf16"]);
      }
    }
  });

  test("produces deterministic receipt_sha256 regardless of input property order", async () => {
    const r1 = await verifyClaimGrounding({
      timestamp_utc: "2026-12-07T00:00:00.000Z",
      sources: [{ id: "s1", text: "Hello ProofGate" }],
      claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote: "ProofGate" }],
    });
    const r2 = await verifyClaimGrounding({
      claims: [{ verbatim_quote: "ProofGate", source_id: "s1", claim_id: "c1" }],
      sources: [{ text: "Hello ProofGate", id: "s1" }],
      timestamp_utc: "2026-12-07T00:00:00.000Z",
    });

    expect(r1.target_hash).toBe(r2.target_hash);
    expect(r1.receipt_sha256).toBe(r2.receipt_sha256);
  });

  test("rejects missing required fields and invalid types with InvalidInputError (400) before execution", async () => {
    const invalidCases: unknown[] = [
      { sources: [{ id: "s1", text: "Hello" }], claims: [{ source_id: "s1" }] },
      { sources: [{ id: "s1", text: "Hello" }], claims: [{ verbatim_quote: "Hello" }] },
      { sources: [{ text: "Hello" }], claims: [{ source_id: "s1", verbatim_quote: "Hello" }] },
      { sources: [{ id: "s1" }], claims: [{ source_id: "s1", verbatim_quote: "Hello" }] },
      {
        sources: [{ id: "s1", text: "Hello" }],
        claims: [{ source_id: "s1", verbatim_quote: "Hello", expected_offset: -1 }],
      },
      {
        sources: [{ id: "s1", text: "Hello" }],
        claims: [{ source_id: "s1", verbatim_quote: "Hello" }],
        unexpected_field: true,
      },
    ];

    for (const badInput of invalidCases) {
      try {
        await verifyClaimGrounding(badInput as never);
        expect.unreachable("Expected InvalidInputError");
      } catch (error) {
        expect(error).toBeInstanceOf(InvalidInputError);
        expect((error as InvalidInputError).statusCode).toBe(400);
      }
    }
  });
});
