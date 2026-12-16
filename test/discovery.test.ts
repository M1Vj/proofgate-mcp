import { expect, test } from "bun:test";
import { createWorkerHandler } from "../apps/worker/src/index.ts";
import { TOOL_DEFINITIONS } from "../packages/core/src/index.ts";

// Pin the public tool set independently: both documents are generated from the same registry.
const expectedNames = [
  "verify_claim_grounding",
  "verify_email_auth",
  "verify_hreflang_live",
  "verify_merchant_feed",
  "verify_web_release",
];

test("discovery links to an OpenAPI POST with the exact input schema for every tool", async () => {
  const worker = createWorkerHandler();
  const origin = "https://discovery.example:8443";
  const discovery = await worker.fetch(new Request(`${origin}/.well-known/mcp.json`));
  expect(discovery.status).toBe(200);
  const manifest = (await discovery.json()) as {
    endpoints: { openapi: string };
    tools: { name: string; inputSchema: unknown }[];
  };
  expect(manifest.endpoints.openapi).toBe(`${origin}/openapi.json`);
  expect(manifest.tools.map((tool) => tool.name).sort()).toEqual(expectedNames);

  const response = await worker.fetch(new Request(manifest.endpoints.openapi));
  expect(response.status).toBe(200);
  const spec = (await response.json()) as {
    openapi: string;
    servers: { url: string }[];
    paths: Record<string, {
      post?: {
        operationId: string;
        responses: Record<string, { description: string }>;
        requestBody: { required: boolean; content: { "application/json": { schema: unknown } } };
      };
    }>;
  };
  expect(spec.openapi).toBe("3.0.2");
  expect(spec.servers).toEqual([{ url: origin }]);
  expect(Object.keys(spec.paths).filter((path) => path.startsWith("/v1/")).sort()).toEqual(
    expectedNames.map((name) => `/v1/${name}`),
  );

  for (const { name, inputSchema } of TOOL_DEFINITIONS) {
    const tool = manifest.tools.find((item) => item.name === name);
    expect(tool?.inputSchema).toEqual(inputSchema);
    const post = spec.paths[`/v1/${name}`]?.post;
    expect(post?.operationId).toBe(name);
    expect(post?.responses?.["500"]).toEqual({ description: "Internal server error" });
    expect(post?.requestBody.required).toBe(true);
    expect(post?.requestBody.content["application/json"].schema).toEqual(inputSchema);
  }
});
