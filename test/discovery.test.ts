import { expect, test } from "bun:test";
import { createWorkerHandler } from "../apps/worker/src/index.ts";
import { handleMcpRequest, TOOL_DEFINITIONS, validateHreflangLiveInput } from "../packages/core/src/index.ts";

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
    tools: { name: string; description: string; inputSchema: unknown }[];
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
    const rest = post?.requestBody.content["application/json"].schema;
    if (name !== "verify_hreflang_live") {
      expect(rest).toEqual(inputSchema);
      continue;
    }
    expect(tool?.description).toContain("Supply exactly one nonempty list. The other may be omitted or empty.");
    expect(tool?.inputSchema).not.toHaveProperty("oneOf");
    expect(rest).toEqual({
      ...inputSchema,
      type: "object",
      oneOf: [
        { required: ["urls"], properties: { urls: { minItems: 1 } } },
        { required: ["pages"], properties: { pages: { minItems: 1 } } },
      ],
    });
    for (const key of ["urls", "pages"]) {
      expect(rest).toHaveProperty(`properties.${key}.type`, "array");
      expect(rest).toHaveProperty(`properties.${key}.maxItems`, 25);
    }
  }
});

test("hreflang input modes allow an omitted or empty alternate but reject null and two populated modes", () => {
  const pages = [{ url: "https://fixture.example/", html: "" }];
  const urls = ["https://fixture.example/"];
  for (const input of [{ pages }, { urls }, { pages, urls: [] }, { pages: [], urls }]) {
    expect(() => validateHreflangLiveInput(input)).not.toThrow();
  }
  for (const input of [{ urls: null }, { pages, urls: null }]) {
    expect(() => validateHreflangLiveInput(input)).toThrow("urls must be an array of URL strings");
  }
  expect(() => validateHreflangLiveInput({ pages: null })).toThrow("pages must be an array");
  expect(() => validateHreflangLiveInput({ pages, urls })).toThrow("not both simultaneously");
  expect(() => validateHreflangLiveInput({ pages: [], urls: [] })).toThrow("Either non-empty");
});

test("hreflang discovery advertises the optional HTTP status range", async () => {
  const origin = "https://discovery.example";
  const worker = createWorkerHandler();
  type Tool = { name: string; inputSchema: unknown };
  type StatusSchema = {
    properties: { pages: { items: { required: string[]; properties: { status: unknown } } } };
  };
  const matches = (tools: Tool[]) =>
    tools.find((tool) => tool.name === "verify_hreflang_live")?.inputSchema;
  const rpc = (await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "tools/list" })) as {
    result: { tools: Tool[] };
  };
  const manifest = (await (await worker.fetch(new Request(`${origin}/.well-known/mcp.json`))).json()) as {
    tools: Tool[];
  };
  const spec = (await (await worker.fetch(new Request(`${origin}/openapi.json`))).json()) as {
    paths: Record<string, { post: { requestBody: { content: { "application/json": { schema: unknown } } } } }>;
  };
  for (const inputSchema of [
    matches(rpc.result.tools),
    matches(manifest.tools),
    spec.paths["/v1/verify_hreflang_live"]?.post.requestBody.content["application/json"].schema,
  ]) {
    const items = (inputSchema as StatusSchema)?.properties.pages.items;
    expect(items?.properties.status).toEqual({ type: "integer", minimum: 100, maximum: 599 });
    expect(items?.required).toEqual(["url", "html"]);
  }
});

test("hreflang runtime accepts only HTTP status integers within the advertised range", () => {
  const page = { url: "https://snapshot.example/", html: "<html></html>" };
  expect(() => validateHreflangLiveInput({ pages: [page] })).not.toThrow();
  for (const status of [100, 200, 599]) {
    expect(() => validateHreflangLiveInput({ pages: [{ ...page, status }] })).not.toThrow();
  }
  for (const status of [99, 600, 200.5, "200", null]) {
    expect(() => validateHreflangLiveInput({ pages: [{ ...page, status }] }))
      .toThrow("pages[0].status must be an HTTP integer between 100 and 599");
  }
});
