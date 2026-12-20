import {
  MCP_PROTOCOL_VERSION,
  OperationalFetchError,
  PROOFGATE_SERVER_INFO,
  ProofGateError,
  SsrfBlockedError,
  TOOL_DEFINITIONS,
  handleMcpRequest,
  isPrivateOrReservedIp,
  isProofGateToolName,
  runTool,
  type FetchLike,
  type ProofGateToolName,
  type ResolveHostIpsFn,
} from "../../../packages/core/src/index.ts";
import {
  PRICING_CATALOG,
  evaluatePaymentGate,
  hasValidApiKeyHeader,
  isWithinFreeDemoBounds,
  resolvePaymentMode,
  settleX402Payment,
  type WorkerEnv,
  type X402SettlementContext,
} from "./paymentGate.ts";

const CLOUDFLARE_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, X-RapidAPI-Proxy-Secret, PAYMENT-SIGNATURE, Mcp-Session-Id, MCP-Protocol-Version",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
};

interface CloudflareDohAnswer {
  type?: number;
  data?: string;
}

interface CloudflareDohResponse {
  Status?: number;
  Answer?: CloudflareDohAnswer[];
}

export function createCloudflareDohResolver(dohFetchImpl?: FetchLike): ResolveHostIpsFn {
  return async (hostname: string, signal?: AbortSignal): Promise<string[]> => {
    const fetchImpl = dohFetchImpl ?? globalThis.fetch;
    if (typeof fetchImpl !== "function") {
      throw new OperationalFetchError("No fetch implementation available for DoH DNS resolution", 502);
    }

    const queryType = async (rrType: "A" | "AAAA", expectedCode: 1 | 28): Promise<string[]> => {
      const url = new URL(CLOUDFLARE_DOH_ENDPOINT);
      url.searchParams.set("name", hostname);
      url.searchParams.set("type", rrType);

      let res: Response;
      try {
        res = await fetchImpl(url.toString(), {
          method: "GET",
          headers: { Accept: "application/dns-json" },
          signal,
        });
      } catch (error) {
        if (signal?.aborted) {
          throw new OperationalFetchError(`DoH ${rrType} resolution timed out for ${hostname}`, 504);
        }
        const message = error instanceof Error ? error.message : String(error);
        throw new OperationalFetchError(`DoH ${rrType} resolution failed for ${hostname}: ${message}`, 502);
      }

      if (!res.ok) {
        throw new OperationalFetchError(
          `DoH ${rrType} resolution returned HTTP ${res.status} for ${hostname}`,
          502,
        );
      }

      let parsed: CloudflareDohResponse;
      try {
        parsed = (await res.json()) as CloudflareDohResponse;
      } catch {
        throw new OperationalFetchError(`DoH ${rrType} returned malformed JSON for ${hostname}`, 502);
      }

      // Status 0 = NOERROR; Status 3 (NXDOMAIN) and other RCODEs are operational DNS errors (502)
      if (parsed.Status === 3) {
        throw new OperationalFetchError(
          `DoH ${rrType} returned NXDOMAIN for ${hostname}`,
          502,
        );
      }
      if (parsed.Status !== undefined && parsed.Status !== 0) {
        throw new OperationalFetchError(
          `DoH ${rrType} returned DNS RCODE ${parsed.Status} for ${hostname}`,
          502,
        );
      }

      const answers = Array.isArray(parsed.Answer) ? parsed.Answer : [];
      return answers
        .filter((ans) => ans.type === expectedCode && typeof ans.data === "string")
        .map((ans) => ans.data!.trim())
        .filter(Boolean);
    };

    const [aRecords, aaaaRecords] = await Promise.all([
      queryType("A", 1),
      queryType("AAAA", 28),
    ]);
    const ips = [...aRecords, ...aaaaRecords];

    for (const ip of ips) {
      if (isPrivateOrReservedIp(ip)) {
        throw new SsrfBlockedError(
          `Blocked DoH-resolved non-public IP address (${ip}) for host: ${hostname}`,
        );
      }
    }

    return ips;
  };
}

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

export interface CreateWorkerHandlerOptions {
  fetchImpl?: FetchLike;
  resolveHostIps?: ResolveHostIpsFn;
  dohFetchImpl?: FetchLike;
  facilitatorFetchImpl?: FetchLike;
}

export function buildDiscoveryManifest(origin: string) {
  return {
    name: PROOFGATE_SERVER_INFO.name,
    version: PROOFGATE_SERVER_INFO.version,
    protocolVersion: MCP_PROTOCOL_VERSION,
    description:
      "Deterministic live and offline preflight verification MCP server emitting SHA-256 hashed proofgate_receipt_v1 JSON evidence receipts.",
    transport: "streamable-http",
    endpoints: {
      mcp: `${origin}/mcp`,
      rest: `${origin}/v1/{tool}`,
      openapi: `${origin}/openapi.json`,
      health: `${origin}/health`,
    },
    pricing: Object.values(PRICING_CATALOG),
    tools: TOOL_DEFINITIONS.map((tool) => ({
      name: tool.name,
      title: tool.title,
      description: tool.description,
      inputSchema: tool.inputSchema,
    })),
  };
}

export function buildOpenApiSpec(origin: string) {
  const str = { type: "string" };
  const strings = { type: "array", items: str };
  const digest = { ...str, pattern: "^[a-f0-9]{64}$" };
  const object = (properties: Record<string, unknown>) => ({
    type: "object", required: Object.keys(properties), properties,
  });
  const receiptSchema = object({
    schema_version: { ...str, enum: ["proofgate_receipt_v1"] },
    tool: { ...str, enum: TOOL_DEFINITIONS.map(({ name }) => name) },
    timestamp_utc: str,
    target_hash: digest,
    status: { ...str, enum: ["pass", "fail", "partial"] },
    summary: str,
    findings: {
      type: "array",
      items: object({
        id: str, severity: { ...str, enum: ["error", "warning", "info"] },
        locator: str, message: str, remediation: str,
      }),
    },
    diff_vs_baseline: {
      ...object({ new: strings, open: strings, resolved: strings }), nullable: true,
    },
    not_tested: { type: "array", items: object({ item: str, reason: str }) },
    receipt_sha256: digest,
  });
  const paths: Record<string, unknown> = {
    "/health": {
      get: {
        operationId: "getHealth",
        summary: "Service health and pricing catalog",
        responses: {
          "200": {
            description: "Service health and pricing metadata",
            content: { "application/json": { schema: { type: "object" } } },
          },
        },
      },
    },
  };

  for (const tool of TOOL_DEFINITIONS) {
    paths[`/v1/${tool.name}`] = {
      post: {
        operationId: tool.name,
        summary: tool.title,
        description: tool.description,
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: tool.name === "verify_hreflang_live"
                ? {
                    ...tool.inputSchema,
                    oneOf: ["urls", "pages"].map((key) => ({
                      required: [key],
                      properties: { [key]: { minItems: 1 } },
                    })),
                  }
                : tool.inputSchema,
            },
          },
        },
        responses: {
          "200": {
            description: "Completed verification receipt; its verdict can be pass, fail, or partial",
            content: { "application/json": { schema: { $ref: "#/components/schemas/ProofGateReceiptV1" } } },
          },
          "400": { description: "Invalid input (unbilled)" },
          "402": { description: "Payment required (x402 v2 or API key)" },
          "403": { description: "SSRF target blocked (unbilled)" },
          "500": { description: "Internal server error" },
          "502": { description: "Upstream operational fetch failure (unbilled)" },
        },
      },
    };
  }

  return {
    openapi: "3.0.2",
    info: {
      title: "ProofGate MCP Verification API",
      version: PROOFGATE_SERVER_INFO.version,
      description:
        "Deterministic live and offline preflight verification API emitting SHA-256 hashed proofgate_receipt_v1 JSON receipts.",
      license: { name: "MIT", url: "https://github.com/M1Vj/proofgate-mcp/blob/main/LICENSE" },
    },
    servers: [{ url: origin }],
    paths,
    components: { schemas: { ProofGateReceiptV1: receiptSchema } },
  };
}

function extractMcpToolCalls(
  payload: unknown,
): Array<{ batchIndex: number; tool: ProofGateToolName; args: unknown }> {
  const items = Array.isArray(payload) ? payload : [payload];
  const calls: Array<{ batchIndex: number; tool: ProofGateToolName; args: unknown }> = [];
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const hasId = Object.prototype.hasOwnProperty.call(obj, "id") && obj["id"] !== undefined;
    if (!hasId) continue;
    if (obj["jsonrpc"] === "2.0" && obj["method"] === "tools/call") {
      const params = obj["params"];
      if (params && typeof params === "object" && !Array.isArray(params)) {
        const name = (params as Record<string, unknown>)["name"];
        if (typeof name === "string" && isProofGateToolName(name)) {
          calls.push({
            batchIndex: i,
            tool: name,
            args: (params as Record<string, unknown>)["arguments"] ?? {},
          });
        }
      }
    }
  }
  return calls;
}

export function createWorkerHandler(options: CreateWorkerHandlerOptions = {}) {
  const resolveHostIps: ResolveHostIpsFn =
    options.resolveHostIps ?? createCloudflareDohResolver(options.dohFetchImpl);

  return {
    async fetch(request: Request, env: WorkerEnv = {}): Promise<Response> {
      const url = new URL(request.url);
      const path = url.pathname;

      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }

      if (request.method === "GET" && (path === "/" || path === "/health")) {
        return jsonResponse({
          service: PROOFGATE_SERVER_INFO.name,
          version: PROOFGATE_SERVER_INFO.version,
          status: "ok",
          payment_mode: resolvePaymentMode(env),
          discovery: `${url.origin}/.well-known/mcp.json`,
          mcp_endpoint: `${url.origin}/mcp`,
          pricing: Object.values(PRICING_CATALOG),
        });
      }

      if (request.method === "GET" && path === "/.well-known/mcp.json") {
        return jsonResponse(buildDiscoveryManifest(url.origin));
      }

      if (request.method === "GET" && path === "/openapi.json") {
        return jsonResponse(buildOpenApiSpec(url.origin));
      }

      // MCP 2025-03-26 Streamable HTTP: GET /mcp is not supported -> 405 Method Not Allowed with Allow: POST
      if (path === "/mcp" && request.method !== "POST") {
        return jsonResponse(
          { error: "METHOD_NOT_ALLOWED", message: "Streamable HTTP MCP endpoint requires POST /mcp." },
          405,
          { Allow: "POST" },
        );
      }

      // REST endpoint: POST /v1/:tool
      if (request.method === "POST" && path.startsWith("/v1/")) {
        const toolName = path.slice("/v1/".length);
        if (!isProofGateToolName(toolName)) {
          return jsonResponse(
            {
              error: "UNKNOWN_TOOL",
              message: `Unknown verification tool '${toolName}'.`,
              available_tools: TOOL_DEFINITIONS.map((t) => t.name),
            },
            404,
          );
        }

        let body: unknown;
        try {
          body = await request.json();
        } catch {
          return jsonResponse({ error: "INVALID_JSON", message: "Request body must be valid JSON." }, 400);
        }

        const gate = await evaluatePaymentGate({
          request,
          tool: toolName,
          args: body,
          env,
          facilitatorFetchImpl: options.facilitatorFetchImpl,
        });
        if (!gate.allowed && gate.response) {
          return gate.response;
        }

        try {
          const receipt = await runTool(toolName, body, {
            fetchImpl: options.fetchImpl,
            resolveHostIps,
          });
          const extraHeaders: Record<string, string> = {};
          if (gate.settlement) {
            const settlement = await settleX402Payment(gate.settlement);
            if (!settlement.settled && settlement.response) {
              return settlement.response;
            }
            if (settlement.paymentResponseHeader) {
              extraHeaders["PAYMENT-RESPONSE"] = settlement.paymentResponseHeader;
            }
          }
          return jsonResponse(receipt, 200, extraHeaders);
        } catch (error) {
          if (error instanceof ProofGateError) {
            return jsonResponse({ error: error.code, message: error.message }, error.statusCode);
          }
          const message = error instanceof Error ? error.message : String(error);
          return jsonResponse({ error: "INTERNAL_ERROR", message }, 500);
        }
      }

      // Streamable HTTP MCP endpoint: POST /mcp
      if (request.method === "POST" && path === "/mcp") {
        let payload: unknown;
        try {
          payload = await request.json();
        } catch {
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32700, message: "Parse error: request body must be valid JSON." },
            },
            400,
          );
        }

        let pendingSettlement: X402SettlementContext | undefined;
        let paidBatchIndex: number | undefined;
        const mode = resolvePaymentMode(env);
        const toolCalls = extractMcpToolCalls(payload);
        if (mode !== "disabled" && toolCalls.length > 0) {
          const paidCalls = toolCalls.filter((call) => !isWithinFreeDemoBounds(call.tool, call.args));
          if (paidCalls.length === 1) {
            const call = paidCalls[0]!;
            const gate = await evaluatePaymentGate({
              request,
              tool: call.tool,
              args: call.args,
              env,
              facilitatorFetchImpl: options.facilitatorFetchImpl,
            });
            if (!gate.allowed && gate.response) {
              return gate.response;
            }
            pendingSettlement = gate.settlement;
            paidBatchIndex = call.batchIndex;
          } else if (paidCalls.length > 1) {
            const apiKeyAllowed =
              (mode === "api_key" || mode === "hybrid") &&
              (await hasValidApiKeyHeader(request.headers, env));
            if (!apiKeyAllowed) {
              return jsonResponse(
                {
                  error: "BATCH_PAID_CALL_LIMIT",
                  message:
                    "Batch requests may include at most one x402-paid tools/call per HTTP request; send separate requests or authenticate with a Bearer API key.",
                },
                400,
              );
            }
          }
        }

        let paidToolSucceeded = false;
        const rpcResponse = await handleMcpRequest(payload, {
          fetchImpl: options.fetchImpl,
          resolveHostIps,
          onToolSucceeded: (_tool, _receipt, meta) => {
            if (paidBatchIndex !== undefined && meta?.batchIndex === paidBatchIndex) {
              paidToolSucceeded = true;
            }
          },
        });
        if (rpcResponse === null) {
          return new Response(null, { status: 202, headers: CORS_HEADERS });
        }
        const extraHeaders: Record<string, string> = {};
        if (pendingSettlement && paidToolSucceeded) {
          const settlement = await settleX402Payment(pendingSettlement);
          if (!settlement.settled && settlement.response) {
            return settlement.response;
          }
          if (settlement.paymentResponseHeader) {
            extraHeaders["PAYMENT-RESPONSE"] = settlement.paymentResponseHeader;
          }
        }
        return jsonResponse(rpcResponse, 200, extraHeaders);
      }

      return jsonResponse({ error: "NOT_FOUND", message: `Route not found: ${request.method} ${path}` }, 404);
    },
  };
}

export default createWorkerHandler();
