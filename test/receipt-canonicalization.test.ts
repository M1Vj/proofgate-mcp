import { expect, test } from "bun:test";
import { canonicalizeJson, sha256Hex } from "../packages/core/src/receipt.ts";

test("hashes canonical Unicode JSON as UTF-8, not its ASCII-escaped form", async () => {
  const plain = '{"status":"pass","summary":"Café 🌱"}';
  const escaped = String.raw`{"status":"pass","summary":"Caf\u00e9 \ud83c\udf31"}`;
  const reordered = { summary: "Café 🌱", status: "pass" };
  const canonical = canonicalizeJson(reordered);
  expect(canonical).toBe(plain);
  expect(canonicalizeJson(JSON.parse(escaped))).toBe(canonical);
  expect(await sha256Hex(canonical)).toBe(
    "cc39bb2df942126800baed4f03f428a34d069ee45d608fec7341cccb9a6ce21f",
  );
  expect(await sha256Hex(escaped)).toBe(
    "6b4b76124e5f3ee9cbe5fe7ce5bb86a1795a680c8105498d24b09c1797e7c0e2",
  );
});

test("sorts JSON object keys by UTF-16 code units, not Unicode scalar value", () => {
  expect(canonicalizeJson({ "\uE000": 1, "\u{10000}": 2 })).toBe('{"\u{10000}":2,"\uE000":1}');
});
