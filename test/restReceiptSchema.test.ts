import { expect, test } from "bun:test";
import { createWorkerHandler } from "../apps/worker/src/index.ts";
import { verifyReceiptHash, type ProofGateReceiptV1 } from "../packages/core/src/index.ts";

type ReceiptShape =
  | { type: "string"; enum?: readonly string[]; pattern?: string }
  | { type: "array"; items: ReceiptShape }
  | { type: "object"; nullable?: boolean; required: readonly string[];
      properties: Readonly<Record<string, ReceiptShape>> };

function matchesReceipt(schema: ReceiptShape, value: unknown): boolean {
  if (schema.type === "string") {
    return typeof value === "string" &&
      (!schema.enum || schema.enum.includes(value)) &&
      (schema.pattern === undefined || new RegExp(schema.pattern).test(value));
  }
  if (schema.type === "array") {
    if (!Array.isArray(value)) return false;
    for (const item of value) if (!matchesReceipt(schema.items, item)) return false;
    return true;
  }
  if (schema.type !== "object") return false;
  if (value === null) return schema.nullable === true;
  if (typeof value !== "object" || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  return schema.required.every((key) => Object.hasOwn(obj, key)) &&
    Object.entries(schema.properties).every(([key, property]) =>
      !Object.hasOwn(obj, key) || matchesReceipt(property, obj[key]),
    );
}

test("offline REST 200 responses conform for each verdict", async () => {
  const outbound: string[] = [];
  const forbid = (kind: string) => async (): Promise<never> => {
    outbound.push(kind);
    throw new Error(`Unexpected offline transport: ${kind}`);
  };
  const worker = createWorkerHandler({
    fetchImpl: forbid("tool fetch"), dohFetchImpl: forbid("DoH"),
    resolveHostIps: forbid("DNS"), facilitatorFetchImpl: forbid("facilitator"),
  });
  const origin = "https://discovery.example";
  const ts = "2026-12-07T00:00:00.000Z";
  const specRes = await worker.fetch(new Request(`${origin}/openapi.json`));
  expect(specRes.status).toBe(200);
  const spec = (await specRes.json()) as {
    components: { schemas: { ProofGateReceiptV1: ReceiptShape } };
    paths: Record<string, {
      post: { responses: Record<string, { content: { "application/json": { schema: unknown } } }> };
    }>;
  };
  expect(Object.keys(spec.paths).filter((path) => path.startsWith("/v1/")).sort()).toEqual(
    [
      "/v1/verify_claim_grounding",
      "/v1/verify_email_auth",
      "/v1/verify_hreflang_live",
      "/v1/verify_merchant_feed",
      "/v1/verify_web_release",
    ],
  );
  for (const path of Object.keys(spec.paths).filter((value) => value.startsWith("/v1/"))) {
    expect(spec.paths[path]?.post.responses["200"]?.content["application/json"].schema).toEqual({
      $ref: "#/components/schemas/ProofGateReceiptV1",
    });
  }
  const schema = spec.components.schemas.ProofGateReceiptV1;
  async function post(tool: ProofGateReceiptV1["tool"], body: object) {
    const response = await worker.fetch(new Request(`${origin}/v1/${tool}`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ timestamp_utc: ts, ...body }),
    }), { PROOFGATE_PAYMENT_MODE: "disabled" });
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")?.startsWith("application/json")).toBe(true);
    const receipt = (await response.json()) as ProofGateReceiptV1;
    expect(matchesReceipt(schema, receipt)).toBe(true);
    expect(receipt.tool).toBe(tool);
    expect(receipt.timestamp_utc).toBe(ts);
    expect(await verifyReceiptHash(receipt)).toBe(true);
    return receipt;
  }
  const claim = (verbatim_quote: string) => ({
    sources: [{ id: "s1", text: "Deterministic proof receipt." }],
    claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote }],
  });
  const pass = await post("verify_claim_grounding", claim("Deterministic proof"));
  const fail = await post("verify_claim_grounding", {
    ...claim("absent quote"), baseline_finding_ids: ["prior"],
  });
  const partial = await post("verify_email_auth", {
    domain: "offline-missing.example",
    snapshot: {
      spf: ["v=spf1 include:omitted.example -all"],
      dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@offline-missing.example"],
    },
  });
  const webUrl = "https://launch.example/contact";
  await post("verify_web_release", {
    url: webUrl, status_code: 200, expected_canonical: webUrl,
    html: `<html><head><link rel="canonical" href="${webUrl}"></head><body>Launch</body></html>`,
    headers: {
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
      "Content-Security-Policy": "default-src 'self'",
      "X-Content-Type-Options": "nosniff",
    },
    check_robots_txt: false,
    check_llms_txt: false,
  });
  const en = "https://shop.example/en-us/widget";
  const es = "https://shop.example/es-mx/widget";
  const html = `<html><head><link rel="alternate" hreflang="en-US" href="${en}"><link rel="alternate" hreflang="es-MX" href="${es}"><link rel="alternate" hreflang="x-default" href="${en}"></head><body>Widget</body></html>`;
  await post("verify_hreflang_live", { pages: [{ url: en, html }, { url: es, html }] });
  await post("verify_merchant_feed", {
    sample_head_checks: 0,
    tsv_content: [
      "id\ttitle\tdescription\tlink\timage_link\tavailability\tprice",
      "sku-1\tCanvas Backpack\tDurable everyday pack\thttps://store.example/p/sku-1\thttps://cdn.store.example/sku-1.jpg\tin_stock\t49.99 USD",
    ].join("\n"),
  });
  expect(outbound).toEqual([]);
  expect([pass.status, fail.status, partial.status]).toEqual(["pass", "fail", "partial"]);
  expect(pass.diff_vs_baseline).toBeNull();
  expect(fail.diff_vs_baseline).toEqual({ new: ["FABRICATED_QUOTE:c1"], open: [], resolved: ["prior"] });
  expect(partial.not_tested.map(({ item }) => item)).toContain("Unresolved nested SPF includes");
  const omittedBaseline = Object.fromEntries(
    Object.entries(pass).filter(([key]) => key !== "diff_vs_baseline"),
  );
  for (const malformed of [
    {}, { ...pass, status: "unknown" }, omittedBaseline, { ...fail, diff_vs_baseline: {} },
    { ...fail, findings: [null] }, { ...pass, receipt_sha256: 17 },
    { ...pass, receipt_sha256: "z".repeat(64) },
  ]) expect(matchesReceipt(schema, malformed)).toBe(false);
  expect(matchesReceipt(schema, { ...pass, synthetic_extension: true })).toBe(true);
});
