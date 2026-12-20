import { canonicalizeJson } from "./receipt.ts";
import { verifyClaimGrounding } from "./tools/claimGrounding.ts";
import { verifyEmailAuth } from "./tools/emailAuth.ts";
import { verifyHreflangLive } from "./tools/hreflangLive.ts";
import { verifyMerchantFeed } from "./tools/merchantFeed.ts";
import { verifyWebRelease } from "./tools/webRelease.ts";
import { validateToolInput } from "./validation.ts";
import {
  InvalidInputError,
  ProofGateError,
  type ProofGateReceiptV1,
  type ProofGateToolName,
  type ToolExecutionOptions,
  type VerifyClaimGroundingInput,
  type VerifyEmailAuthInput,
  type VerifyHreflangLiveInput,
  type VerifyMerchantFeedInput,
  type VerifyWebReleaseInput,
} from "./types.ts";

export const PROOFGATE_SERVER_INFO = {
  name: "proofgate-mcp",
  version: "1.0.2",
} as const;

export const MCP_PROTOCOL_VERSION = "2025-03-26" as const;

export interface McpToolDefinition {
  name: ProofGateToolName;
  title: string;
  description: string;
  annotations: {
    readOnlyHint: true;
    destructiveHint: false;
    idempotentHint: true;
    openWorldHint: boolean;
  };
  inputSchema: Record<string, unknown>;
}

const BASELINE_SCHEMA_PROPERTIES = {
  baseline_finding_ids: {
    type: "array",
    items: { type: "string" },
    description: "Optional array of finding IDs from a prior receipt to compute new/open/resolved diff.",
  },
  baseline_receipt: {
    type: "object",
    properties: {
      findings: {
        type: "array",
        items: {
          type: "object",
          properties: { id: { type: "string" } },
          required: ["id"],
        },
      },
    },
    description: "Optional prior proofgate_receipt_v1 object for baseline diffing.",
  },
  timestamp_utc: {
    type: "string",
    description: "Optional calendar-valid UTC timestamp override: YYYY-MM-DDTHH:mm:ss[.fraction] followed by Z or +00:00. Seconds must be 00–59; accepted text is preserved.",
  },
};

export const TOOL_DEFINITIONS: readonly McpToolDefinition[] = [
  {
    name: "verify_claim_grounding",
    title: "Verify Claim Grounding",
    description:
      "Deterministic zero-LLM verifier that checks verbatim quotes and optional character offsets against supplied source texts, emitting a SHA-256 proofgate_receipt_v1.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["sources", "claims"],
      properties: {
        sources: {
          type: "array",
          description: "Source IDs must be unique and are matched exactly, including case and whitespace.",
          items: {
            type: "object",
            required: ["id", "text"],
            properties: {
              id: { type: "string" },
              text: { type: "string" },
            },
          },
        },
        claims: {
          type: "array",
          minItems: 1,
          items: {
            type: "object",
            required: ["source_id", "verbatim_quote"],
            properties: {
              claim_id: {
                type: "string",
                description: "Optional ID, trimmed before use. Omitted or blank IDs become claim-<one-based position>. Effective IDs must be unique.",
              },
              source_id: { type: "string" },
              verbatim_quote: { type: "string" },
              expected_offset: {
                type: "integer",
                minimum: 0,
                description:
                  "Optional zero-based UTF-16 code-unit index of the quote start in the original source text, including when whitespace normalization is enabled.",
              },
            },
          },
        },
        normalize_whitespace: { type: "boolean", default: false },
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
  {
    name: "verify_email_auth",
    title: "Verify Email Authentication (SPF/DMARC/DKIM)",
    description:
      "Deterministic SPF, DMARC, and explicit DKIM selector verifier supporting offline snapshots and live DNS-over-HTTPS with RFC 7208 10-lookup and cycle detection.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["domain"],
      properties: {
        domain: { type: "string", description: "Target domain name (e.g. example.com)." },
        dkim_selectors: {
          type: "array",
          items: { type: "string" },
          description: "Explicit DKIM selectors to verify at <selector>._domainkey.<domain>.",
        },
        snapshot: {
          type: "object",
          properties: {
            spf: { type: "array", items: { type: "string" } },
            dmarc: { type: "array", items: { type: "string" } },
            dkim: {
              type: "object",
              additionalProperties: { type: "array", items: { type: "string" } },
            },
            spf_includes: {
              type: "object",
              additionalProperties: { type: "array", items: { type: "string" } },
            },
          },
        },
        doh_endpoint: { type: "string", description: "Optional DNS-over-HTTPS JSON endpoint." },
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
  {
    name: "verify_web_release",
    title: "Verify Web Release Preflight",
    description:
      "Deterministic live or offline HTML/header preflight checking HTTP status, noindex directives, canonical tag, security headers, robots.txt/llms.txt, and optional form contracts.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: {
          type: "string",
          description:
            "Public HTTP(S) page URL. Fetches the page if html is omitted and provides the origin for enabled policy checks without inline content.",
        },
        html: {
          type: "string",
          description:
            "HTML to verify instead of fetching the page. For no network requests, omit url or supply inline content for every enabled robots.txt or llms.txt check. Without a URL or inline policy content, that policy check is reported as not tested.",
        },
        status_code: { type: "integer", description: "HTTP status code for offline verification (default 200)." },
        headers: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "HTTP response headers for offline verification.",
        },
        expected_canonical: { type: "string" },
        check_robots_txt: {
          type: "boolean",
          default: false,
          description: "Enable the robots.txt check. With a URL, fetches the file if inline content is omitted.",
        },
        check_llms_txt: {
          type: "boolean",
          default: false,
          description: "Enable the llms.txt check. With a URL, fetches the file if inline content is omitted.",
        },
        robots_txt_content: { type: "string" },
        llms_txt_content: { type: "string" },
        form_contract: {
          type: "object",
          properties: {
            form_id: { type: "string" },
            action: { type: "string" },
            method: { type: "string" },
            required_inputs: { type: "array", items: { type: "string" } },
          },
        },
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
  {
    name: "verify_hreflang_live",
    title: "Verify Hreflang Cluster",
    description:
      "Deterministic hreflang cluster verifier (<= 25 URLs or HTML fixtures) validating BCP-47 tags, self-references, reciprocal return links, conflicts, and x-default advisory. Supply exactly one nonempty list. The other may be omitted or empty.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        urls: {
          type: "array",
          maxItems: 25,
          items: { type: "string", pattern: "\\S" },
        },
        pages: {
          type: "array",
          maxItems: 25,
          items: {
            type: "object",
            required: ["url", "html"],
            properties: {
              url: { type: "string" },
              html: { type: "string" },
              status: { type: "integer", minimum: 100, maximum: 599 },
              headers: {
                type: "object",
                additionalProperties: { type: "string" },
              },
            },
          },
        },
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
  {
    name: "verify_merchant_feed",
    title: "Verify Google Merchant Feed (TSV)",
    description:
      "Deterministic Google Merchant TSV preflight (<= 5,000 rows) validating required columns, duplicate IDs, price syntax, availability enum, https links, and optional <= 10 HEAD checks.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        tsv_content: { type: "string" },
        feed_url: { type: "string" },
        sample_head_checks: { type: "integer", minimum: 0, maximum: 10, default: 0 },
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
];

export const TOOL_NAMES: readonly ProofGateToolName[] = TOOL_DEFINITIONS.map((t) => t.name);

export function isProofGateToolName(value: string): value is ProofGateToolName {
  return (TOOL_NAMES as readonly string[]).includes(value);
}

export async function runTool(
  name: ProofGateToolName,
  args: unknown,
  options: ToolExecutionOptions = {},
): Promise<ProofGateReceiptV1> {
  validateToolInput(name, args);
  switch (name) {
    case "verify_claim_grounding":
      return verifyClaimGrounding(args as VerifyClaimGroundingInput);
    case "verify_email_auth":
      return verifyEmailAuth(args as VerifyEmailAuthInput, options);
    case "verify_web_release":
      return verifyWebRelease(args as VerifyWebReleaseInput, options);
    case "verify_hreflang_live":
      return verifyHreflangLive(args as VerifyHreflangLiveInput, options);
    case "verify_merchant_feed":
      return verifyMerchantFeed(args as VerifyMerchantFeedInput, options);
    default: {
      const exhaustive: never = name;
      throw new InvalidInputError(`Unknown tool: ${String(exhaustive)}`);
    }
  }
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface McpHandlerOptions extends ToolExecutionOptions {
  onToolSucceeded?: (
    tool: ProofGateToolName,
    receipt: ProofGateReceiptV1,
    meta?: { batchIndex: number; id: string | number | null },
  ) => Promise<void> | void;
}

async function handleSingleMcpRequest(
  payload: unknown,
  options: McpHandlerOptions = {},
  batchIndex = 0,
): Promise<JsonRpcResponse | null> {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid JSON-RPC request object" },
    };
  }

  const req = payload as Partial<JsonRpcRequest>;
  const hasId =
    Object.prototype.hasOwnProperty.call(payload, "id") &&
    (payload as Record<string, unknown>)["id"] !== undefined;
  const id = hasId ? (req.id ?? null) : null;

  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Request must specify jsonrpc: '2.0' and string method" },
    };
  }

  // Per JSON-RPC 2.0 & MCP 2025-03-26: any object without "id" is a notification -> no response (null)
  if (!hasId) {
    return null;
  }

  if (req.method === "notifications/initialized" || req.method.startsWith("notifications/")) {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: PROOFGATE_SERVER_INFO,
      },
    };
  }

  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: TOOL_DEFINITIONS,
      },
    };
  }

  if (req.method === "tools/call") {
    const params = req.params;
    if (!params || typeof params !== "object" || typeof params["name"] !== "string") {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "tools/call requires params.name string" },
      };
    }

    const toolName = params["name"];
    if (!isProofGateToolName(toolName)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown tool: '${toolName}'` },
      };
    }

    const toolArgs = params["arguments"] ?? {};
    try {
      validateToolInput(toolName, toolArgs);
      const receipt = await runTool(toolName, toolArgs, {
        fetchImpl: options.fetchImpl,
        resolveHostIps: options.resolveHostIps,
      });
      if (options.onToolSucceeded) {
        await options.onToolSucceeded(toolName, receipt, { batchIndex, id });
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: canonicalizeJson(receipt),
            },
          ],
          structuredContent: receipt,
          isError: false,
        },
      };
    } catch (error) {
      if (error instanceof ProofGateError) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify({ error: error.code, message: error.message }),
              },
            ],
            isError: true,
          },
        };
      }
      const message = error instanceof Error ? error.message : String(error);
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32603, message },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: '${req.method}'` },
  };
}

export function handleMcpRequest(
  payload: unknown[],
  options?: McpHandlerOptions,
): Promise<JsonRpcResponse | JsonRpcResponse[] | null>;
export function handleMcpRequest(
  payload: Record<string, unknown>,
  options?: McpHandlerOptions,
): Promise<JsonRpcResponse | null>;
export function handleMcpRequest(
  payload: unknown,
  options?: McpHandlerOptions,
): Promise<JsonRpcResponse | JsonRpcResponse[] | null>;
export async function handleMcpRequest(
  payload: unknown,
  options: McpHandlerOptions = {},
): Promise<JsonRpcResponse | JsonRpcResponse[] | null> {
  if (Array.isArray(payload)) {
    if (payload.length === 0) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid Request: empty JSON-RPC batch array" },
      };
    }
    const responses: JsonRpcResponse[] = [];
    for (let i = 0; i < payload.length; i++) {
      const res = await handleSingleMcpRequest(payload[i], options, i);
      if (res !== null) {
        responses.push(res);
      }
    }
    return responses.length > 0 ? responses : null;
  }
  return handleSingleMcpRequest(payload, options, 0);
}
