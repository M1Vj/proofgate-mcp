import { describe, expect, test } from "bun:test";
import {
  MCP_PROTOCOL_VERSION,
  canonicalizeJson,
  handleMcpRequest,
  sha256Hex,
  verifyReceiptHash,
  type JsonRpcResponse,
  type ProofGateReceiptV1,
} from "../packages/core/src/index.ts";

describe("MCP JSON-RPC 2.0 Core Handler", () => {
  test("handles initialize, notifications/initialized, ping, tools/list, and tools/call end-to-end", async () => {
    // 1. initialize
    const init = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
    });
    expect(init?.error).toBeUndefined();
    const initResult = init?.result as { protocolVersion: string; serverInfo: { name: string } };
    expect(initResult.protocolVersion).toBe(MCP_PROTOCOL_VERSION);
    expect(initResult.serverInfo.name).toBe("proofgate-mcp");

    // 2. notifications/initialized (notification without id -> null)
    const notif = await handleMcpRequest({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    expect(notif).toBeNull();

    // 3. tools/list
    const list = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    });
    const tools = (list?.result as { tools: Array<{ name: string; inputSchema: Record<string, unknown> }> }).tools;
    expect(tools.map((t) => t.name)).toEqual([
      "verify_claim_grounding",
      "verify_email_auth",
      "verify_web_release",
      "verify_hreflang_live",
      "verify_merchant_feed",
    ]);
    for (const tool of tools) {
      expect(tool.inputSchema["type"]).toBe("object");
    }

    const webRelease = tools.find((tool) => tool.name === "verify_web_release");
    const properties = webRelease?.inputSchema["properties"] as Record<
      string, { description?: string; default?: boolean }
    > | undefined;
    expect(properties?.["html"]?.description).toContain("instead of fetching the page");
    expect(properties?.["html"]?.description).toContain("omit url or supply inline content");
    for (const name of ["robots", "llms"]) {
      const property = properties?.[`check_${name}_txt`];
      expect(property?.default).toBe(false);
      expect(property?.description).toContain("With a URL, fetches the file if inline content is omitted");
    }

    // 4. tools/call
    const call = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "verify_claim_grounding",
        arguments: {
          sources: [{ id: "s1", text: "MCP deterministic proof." }],
          claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote: "deterministic proof" }],
        },
      },
    });
    const callResult = call?.result as {
      isError: boolean;
      content: Array<{ type: string; text: string }>;
      structuredContent: ProofGateReceiptV1;
    };
    expect(callResult.isError).toBe(false);
    expect(callResult.structuredContent.status).toBe("pass");
    expect(await verifyReceiptHash(callResult.structuredContent)).toBe(true);
    expect(JSON.parse(callResult.content[0]!.text).receipt_sha256).toBe(
      callResult.structuredContent.receipt_sha256,
    );

    // 5. Unknown tool -> -32602
    const unknown = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "nonexistent_tool", arguments: {} },
    });
    expect(unknown?.error?.code).toBe(-32602);
  });

  test("describes and uses original UTF-16 claim offsets in MCP", async () => {
    const list = await handleMcpRequest({ jsonrpc: "2.0", id: 20, method: "tools/list" });
    expect(list?.error).toBeUndefined();
    const { tools } = list?.result as {
      tools: Array<{ name: string; inputSchema: Record<string, unknown> }>;
    };
    const grounding = tools.find((tool) => tool.name === "verify_claim_grounding");
    const schema = grounding?.inputSchema as {
      properties: {
        claims: {
          items: {
            required: string[];
            properties: {
              expected_offset: { type: unknown; minimum: unknown; description: unknown };
            };
          };
        };
      };
    } | undefined;
    const claim = schema?.properties.claims.items;
    const offset = claim?.properties.expected_offset;
    // Inspect primitives so asymmetric matchers cannot mutate the shared schema.
    expect(claim?.required.join(",")).toBe("source_id,verbatim_quote");
    expect(offset?.type).toBe("integer");
    expect(offset?.minimum).toBe(0);
    expect(offset?.description).toBe(
      "Optional zero-based UTF-16 code-unit index of the quote start in the original source text, including when whitespace normalization is enabled.",
    );

    const source = "🚀\r\nA\t B";
    for (const [offset, findings] of [[4, []], [3, ["OFFSET_MISMATCH:unicode"]]] as const) {
      const call = await handleMcpRequest({
        jsonrpc: "2.0",
        id: 21 + offset,
        method: "tools/call",
        params: {
          name: "verify_claim_grounding",
          arguments: {
            normalize_whitespace: true,
            sources: [{ id: "s1", text: source }],
            claims: [{
              claim_id: "unicode",
              source_id: "s1",
              verbatim_quote: "A B",
              expected_offset: offset,
            }],
          },
        },
      });
      expect(call?.error).toBeUndefined();
      const { structuredContent } = call?.result as { structuredContent: ProofGateReceiptV1 };
      expect(structuredContent.findings.map((finding) => finding.id)).toEqual([...findings]);
    }
  });

  test("canonicalizeJson preserves __proto__ own property verbatim and sorts '10' before '2'", async () => {
    const parsed = JSON.parse('{"__proto__":{"polluted":true},"2":"two","10":"ten","a":1}');
    const canonical = canonicalizeJson(parsed);
    expect(canonical).toBe('{"10":"ten","2":"two","__proto__":{"polluted":true},"a":1}');

    const withoutProto = JSON.parse('{"2":"two","10":"ten","a":1}');
    expect(canonicalizeJson(withoutProto)).toBe('{"10":"ten","2":"two","a":1}');
    expect(await sha256Hex(canonical)).not.toBe(await sha256Hex(canonicalizeJson(withoutProto)));
  });

  test("MCP 2025-03-26 returns null for any ID-less JSON-RPC object and supports JSON-RPC 2.0 batch arrays", async () => {
    // Any object without "id" returns null (including ID-less ping and ID-less tools/list)
    expect(await handleMcpRequest({ jsonrpc: "2.0", method: "ping" })).toBeNull();
    expect(await handleMcpRequest({ jsonrpc: "2.0", method: "tools/list" })).toBeNull();

    // Empty batch array -> -32600 Invalid Request
    const emptyBatch = (await handleMcpRequest([])) as JsonRpcResponse;
    expect(emptyBatch.error?.code).toBe(-32600);
    expect(emptyBatch.id).toBeNull();

    // Mixed batch -> only requests with id appear in response array
    const mixedBatch = (await handleMcpRequest([
      { jsonrpc: "2.0", id: 10, method: "ping" },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", method: "ping" },
      { jsonrpc: "2.0", id: 11, method: "tools/list" },
    ])) as JsonRpcResponse[];
    expect(Array.isArray(mixedBatch)).toBe(true);
    expect(mixedBatch.length).toBe(2);
    expect(mixedBatch[0]!.id).toBe(10);
    expect(mixedBatch[1]!.id).toBe(11);

    // All-notification batch -> null
    const allNotifs = await handleMcpRequest([
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", method: "ping" },
    ]);
    expect(allNotifs).toBeNull();
  });
});
