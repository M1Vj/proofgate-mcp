import { expect, test } from "bun:test";
import { runCli } from "../apps/cli/src/cli.ts";
import { verifyMerchantFeed, verifyReceiptHash } from "../packages/core/src/index.ts";

const input = {
  sources: [{ id: "s", text: "The gate opened." }],
  claims: [{ claim_id: "c", source_id: "s", verbatim_quote: "gate" }],
};
const json = JSON.stringify(input);
const stub = { findings: [{ id: "FABRICATED_QUOTE:c" }] };

async function verify(flags: string[], baseline: unknown = stub) {
  const reads: string[] = [];
  let stdout = "";
  let stderr = "";
  let fetches = 0;
  const code = await runCli(["verify", "claim-grounding", ...flags], {
    stdout: (text) => { stdout += text; },
    stderr: (text) => { stderr += text; },
    readFile: async (path) => {
      reads.push(path);
      return path === "baseline.json" ? JSON.stringify(baseline) : json;
    },
    fetchImpl: async () => {
      fetches++;
      throw new Error("Unexpected network request");
    },
  });
  return { code, stdout, stderr, reads, fetches };
}

for (const [option, flags] of [
  ["--input", ["--input", "one", "--pretty", "--input", "two"]],
  ["--json", ["--json", "", "--json", json]],
  ["--baseline", ["--baseline", "one", "--input", "input.json", "--baseline", "baseline.json"]],
] as const) {
  test("rejects repeated " + option + " before reading or parsing evidence", async () => {
    const result = await verify([...flags]);
    expect(result).toMatchObject({ code: 2, stdout: "", reads: [], fetches: 0 });
    expect(result.stderr).toContain(option);
    expect(result.stderr).toContain("only once");
  });
}

test("rejects embedded baseline properties before opening the explicit file", async () => {
  for (const embedded of [
    { baseline_finding_ids: [] },
    { baseline_finding_ids: ["stale"] },
    { baseline_receipt: stub },
    { baseline_receipt: null },
    { baseline_finding_ids: null },
  ]) {
    const result = await verify(["--json", JSON.stringify({ ...input, ...embedded }), "--baseline", "baseline.json"]);
    expect(result).toMatchObject({ code: 2, stdout: "", reads: [], fetches: 0 });
    expect(result.stderr).toContain("--baseline");
    expect(result.stderr).toContain(Object.keys(embedded)[0]!);
  }
});

test("rejects another verifier's receipt before validating the current evidence", async () => {
  const merchant = await verifyMerchantFeed({
    tsv_content: [
      "id\ttitle\tdescription\tlink\timage_link\tavailability\tprice",
      "1\tBag\tCanvas bag\thttps://shop.example/bag\thttps://shop.example/bag.jpg\tin_stock\tbad",
    ].join("\n"),
  });
  expect(merchant.findings.map(({ id }) => id)).toEqual(["INVALID_PRICE:row-2"]);
  expect(await verifyReceiptHash(merchant)).toBe(true);
  for (const payload of [json, "{}"]) {
    const result = await verify(["--json", payload, "--baseline", "baseline.json"], merchant);
    expect(result).toMatchObject({ code: 2, stdout: "", reads: ["baseline.json"], fetches: 0 });
    expect(result.stderr).toContain("--baseline");
    expect(result.stderr).toContain("verify_merchant_feed");
    expect(result.stderr).toContain("verify_claim_grounding");
  }
});

test("preserves individual baseline sources, omitted vs empty IDs and repeated --pretty", async () => {
  const resolved = { new: [], open: [], resolved: ["FABRICATED_QUOTE:c"] };
  for (const [flags, diff] of [
    [["--json", json], null],
    [["--json", JSON.stringify({ ...input, baseline_finding_ids: [] })], { new: [], open: [], resolved: [] }],
    [["--json", JSON.stringify({ ...input, baseline_finding_ids: resolved.resolved })], resolved],
    [["--json", JSON.stringify({ ...input, baseline_receipt: stub })], resolved],
    [["--input", "input.json", "--baseline", "baseline.json", "--pretty", "--pretty"], resolved],
  ] as const) {
    const result = await verify([...flags]);
    expect(result).toMatchObject({ code: 0, stderr: "", fetches: 0 });
    const receipt = JSON.parse(result.stdout);
    expect(receipt.diff_vs_baseline).toEqual(diff);
    expect(await verifyReceiptHash(receipt)).toBe(true);
  }
});
