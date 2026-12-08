import {
  constantTimeEqual,
  sha256Hex,
  type FetchLike,
  type ProofGateToolName,
} from "../../../packages/core/src/index.ts";

export type PaymentMode = "disabled" | "api_key" | "x402" | "hybrid";

export interface WorkerEnv {
  PROOFGATE_PAYMENT_MODE?: string;
  PROOFGATE_X402_PAY_TO?: string;
  PROOFGATE_X402_NETWORK?: string;
  PROOFGATE_X402_ASSET?: string;
  PROOFGATE_X402_ASSET_NAME?: string;
  PROOFGATE_X402_FACILITATOR_URL?: string;
  PROOFGATE_API_KEYS_SHA256?: string;
}

export interface ToolPricingEntry {
  tool: ProofGateToolName;
  apifyEvent: string;
  priceUsd: string;
  /** Atomic USDC units (6 decimals, >= 5000 = $0.005 floor). */
  usdcAtomicAmount: string;
  freeDemoSummary: string;
}

export const PRICING_CATALOG: Record<ProofGateToolName, ToolPricingEntry> = {
  verify_claim_grounding: {
    tool: "verify_claim_grounding",
    apifyEvent: "grounding-check",
    priceUsd: "0.005",
    usdcAtomicAmount: "5000",
    freeDemoSummary: "Free for <= 5 claims and <= 20,000 source chars; $0.005 above free demo cap.",
  },
  verify_email_auth: {
    tool: "verify_email_auth",
    apifyEvent: "email-auth-check",
    priceUsd: "0.005",
    usdcAtomicAmount: "5000",
    freeDemoSummary: "Free for offline snapshot mode (<= 2 DKIM selectors); $0.005 for live DoH checks.",
  },
  verify_web_release: {
    tool: "verify_web_release",
    apifyEvent: "web-release-check",
    priceUsd: "0.010",
    usdcAtomicAmount: "10000",
    freeDemoSummary: "Paid tool ($0.010/call when payment mode is active).",
  },
  verify_hreflang_live: {
    tool: "verify_hreflang_live",
    apifyEvent: "hreflang-cluster",
    priceUsd: "0.020",
    usdcAtomicAmount: "20000",
    freeDemoSummary: "Paid tool ($0.020/call when payment mode is active).",
  },
  verify_merchant_feed: {
    tool: "verify_merchant_feed",
    apifyEvent: "merchant-feed-check",
    priceUsd: "0.020",
    usdcAtomicAmount: "20000",
    freeDemoSummary: "Paid tool ($0.020/call when payment mode is active).",
  },
};

const DEFAULT_X402_NETWORK = "eip155:8453";
const DEFAULT_BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const FREE_DEMO_MAX_CLAIMS = 5;
const FREE_DEMO_MAX_SOURCE_CHARS = 20_000;
const FREE_DEMO_MAX_SNAPSHOT_DKIM_SELECTORS = 2;

export function resolvePaymentMode(env: WorkerEnv): PaymentMode {
  const raw = (env.PROOFGATE_PAYMENT_MODE ?? "disabled").trim().toLowerCase();
  if (raw === "disabled" || raw === "api_key" || raw === "x402" || raw === "hybrid") {
    return raw;
  }
  // Fail closed on unrecognized payment mode values
  return "hybrid";
}

export function isWithinFreeDemoBounds(tool: ProofGateToolName, args: unknown): boolean {
  if (!args || typeof args !== "object") {
    return false;
  }
  const obj = args as Record<string, unknown>;

  if (tool === "verify_claim_grounding") {
    const claims = Array.isArray(obj["claims"]) ? obj["claims"] : null;
    const sources = Array.isArray(obj["sources"]) ? obj["sources"] : null;
    if (!claims || !sources) return false;
    if (claims.length === 0 || claims.length > FREE_DEMO_MAX_CLAIMS) {
      return false;
    }
    let totalChars = 0;
    for (const src of sources) {
      if (src && typeof src === "object" && typeof (src as Record<string, unknown>)["text"] === "string") {
        totalChars += ((src as Record<string, unknown>)["text"] as string).length;
      }
    }
    return totalChars <= FREE_DEMO_MAX_SOURCE_CHARS;
  }

  if (tool === "verify_email_auth") {
    const hasSnapshot = obj["snapshot"] !== undefined && typeof obj["snapshot"] === "object" && obj["snapshot"] !== null;
    if (!hasSnapshot) return false;
    const selectors = Array.isArray(obj["dkim_selectors"]) ? obj["dkim_selectors"] : [];
    return selectors.length <= FREE_DEMO_MAX_SNAPSHOT_DKIM_SELECTORS;
  }

  return false;
}

export interface X402ResourceInfo {
  url: string;
  description: string;
  mimeType: "application/json";
}

export interface X402PaymentRequirement {
  scheme: "exact";
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra: {
    name: string;
    version: "2";
  };
}

export interface PaymentRequiredPayload {
  x402Version: 2;
  error: string;
  resource: X402ResourceInfo;
  accepts: [X402PaymentRequirement];
  extensions: Record<string, unknown>;
}

export interface X402PaymentPayload {
  x402Version: 2;
  resource?: X402ResourceInfo;
  accepted: {
    scheme: string;
    network: string;
    amount: string;
    asset: string;
    payTo: string;
    maxTimeoutSeconds?: number;
    extra?: Record<string, unknown>;
  };
  payload: Record<string, unknown>;
  extensions?: Record<string, unknown>;
}

function encodeBase64Utf8(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function decodeBase64Utf8(encoded: string): string {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function decodeAndValidatePaymentSignature(
  rawHeader: string,
  expected: X402PaymentRequirement,
): { ok: true; paymentPayload: X402PaymentPayload } | { ok: false; error: string } {
  let decodedText: string;
  try {
    decodedText = decodeBase64Utf8(rawHeader);
  } catch {
    return { ok: false, error: "PAYMENT-SIGNATURE header is not valid base64 UTF-8." };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(decodedText);
  } catch {
    return { ok: false, error: "PAYMENT-SIGNATURE header does not decode to valid JSON." };
  }

  if (!isPlainObject(parsed)) {
    return { ok: false, error: "PAYMENT-SIGNATURE payload must be a JSON object." };
  }

  if (parsed["x402Version"] !== 2) {
    return { ok: false, error: "PAYMENT-SIGNATURE must specify x402Version: 2." };
  }

  if (!isPlainObject(parsed["payload"])) {
    return { ok: false, error: "PAYMENT-SIGNATURE must include a non-null payload object." };
  }

  const accepted = parsed["accepted"];
  if (!isPlainObject(accepted)) {
    return { ok: false, error: "PAYMENT-SIGNATURE must include an accepted payment requirements object." };
  }

  if (
    accepted["scheme"] !== expected.scheme ||
    accepted["network"] !== expected.network ||
    accepted["amount"] !== expected.amount ||
    accepted["asset"] !== expected.asset ||
    accepted["payTo"] !== expected.payTo
  ) {
    return {
      ok: false,
      error: "PAYMENT-SIGNATURE accepted requirements do not match server paymentRequirements.",
    };
  }

  return { ok: true, paymentPayload: parsed as unknown as X402PaymentPayload };
}

export function buildPaymentRequiredPayload(
  tool: ProofGateToolName,
  resourceUrl: string,
  env: WorkerEnv,
  errorMessage: string,
): PaymentRequiredPayload {
  const pricing = PRICING_CATALOG[tool];
  const network = (env.PROOFGATE_X402_NETWORK ?? DEFAULT_X402_NETWORK).trim() || DEFAULT_X402_NETWORK;
  const asset = (env.PROOFGATE_X402_ASSET ?? DEFAULT_BASE_USDC_ASSET).trim() || DEFAULT_BASE_USDC_ASSET;
  const assetName =
    (env.PROOFGATE_X402_ASSET_NAME ?? "").trim() ||
    (network === DEFAULT_X402_NETWORK ? "USD Coin" : "USDC");
  const payTo = (env.PROOFGATE_X402_PAY_TO ?? "").trim();

  return {
    x402Version: 2,
    error: errorMessage,
    resource: {
      url: resourceUrl,
      description: `ProofGate MCP verification (${tool}): $${pricing.priceUsd} USD`,
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network,
        amount: pricing.usdcAtomicAmount,
        asset,
        payTo,
        maxTimeoutSeconds: 60,
        extra: {
          name: assetName,
          version: "2",
        },
      },
    ],
    extensions: {},
  };
}

export function build402Response(
  tool: ProofGateToolName,
  resourceUrl: string,
  env: WorkerEnv,
  _reason: string,
  errorMessage: string,
): Response {
  const payload = buildPaymentRequiredPayload(tool, resourceUrl, env, errorMessage);
  const encodedHeader = encodeBase64Utf8(JSON.stringify(payload));

  return new Response(JSON.stringify(payload), {
    status: 402,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "PAYMENT-REQUIRED": encodedHeader,
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Expose-Headers": "PAYMENT-REQUIRED",
    },
  });
}

function extractPresentedApiKeys(headers: Headers): string[] {
  const candidates: string[] = [];
  const rapid = headers.get("x-rapidapi-proxy-secret");
  if (rapid && rapid.trim()) {
    candidates.push(rapid.trim());
  }
  const direct = headers.get("x-api-key");
  if (direct && direct.trim()) {
    candidates.push(direct.trim());
  }
  const auth = headers.get("authorization");
  if (auth) {
    const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (match && match[1]?.trim()) {
      candidates.push(match[1].trim());
    }
  }
  return candidates;
}

export async function verifyBearerApiKey(presentedKey: string, env: WorkerEnv): Promise<boolean> {
  const rawList = env.PROOFGATE_API_KEYS_SHA256 ?? "";
  const allowedHashes = rawList
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter((h) => /^[a-f0-9]{64}$/.test(h));
  if (allowedHashes.length === 0) {
    return false;
  }
  const presentedHash = await sha256Hex(presentedKey);
  let matched = false;
  for (const allowed of allowedHashes) {
    if (constantTimeEqual(presentedHash, allowed)) {
      matched = true;
    }
  }
  return matched;
}

export async function hasValidApiKeyHeader(headers: Headers, env: WorkerEnv): Promise<boolean> {
  const candidates = extractPresentedApiKeys(headers);
  if (candidates.length === 0) return false;
  let valid = false;
  for (const key of candidates) {
    if (await verifyBearerApiKey(key, env)) {
      valid = true;
    }
  }
  return valid;
}

function extractPaymentHeader(headers: Headers): string | null {
  const v2 = headers.get("payment-signature");
  if (v2 && v2.trim()) return v2.trim();
  return null;
}

export interface X402SettlementContext {
  facilitatorUrl: string;
  paymentPayload: X402PaymentPayload;
  paymentRequirements: X402PaymentRequirement;
  tool: ProofGateToolName;
  resourceUrl: string;
  env: WorkerEnv;
  facilitatorFetchImpl?: FetchLike;
}

export interface PaymentGateResult {
  allowed: boolean;
  reason: string;
  response?: Response;
  settlement?: X402SettlementContext;
}

export interface SettlementResult {
  settled: boolean;
  reason: string;
  paymentResponseHeader?: string;
  response?: Response;
}

export async function settleX402Payment(
  ctx: X402SettlementContext,
): Promise<SettlementResult> {
  const fetchImpl = ctx.facilitatorFetchImpl ?? globalThis.fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8_000);

  try {
    const settleResponse = await fetchImpl(`${ctx.facilitatorUrl}/settle`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({
        x402Version: 2,
        paymentPayload: ctx.paymentPayload,
        paymentRequirements: ctx.paymentRequirements,
      }),
      signal: controller.signal,
    });

    if (!settleResponse.ok) {
      return {
        settled: false,
        reason: "settlement_rejected",
        response: build402Response(
          ctx.tool,
          ctx.resourceUrl,
          ctx.env,
          "settlement_rejected",
          `Payment facilitator rejected settlement with HTTP ${settleResponse.status}; failing closed.`,
        ),
      };
    }

    const settleData = (await settleResponse.json()) as {
      success?: boolean;
      transaction?: string;
      network?: string;
      payer?: string;
      errorReason?: string;
    };

    if (
      settleData?.success !== true ||
      typeof settleData?.transaction !== "string" ||
      settleData.transaction.length === 0
    ) {
      return {
        settled: false,
        reason: "settlement_failed",
        response: build402Response(
          ctx.tool,
          ctx.resourceUrl,
          ctx.env,
          "settlement_failed",
          settleData?.errorReason
            ? `Payment settlement failed: ${settleData.errorReason}`
            : "Payment settlement was not confirmed with a valid transaction hash; failing closed.",
        ),
      };
    }

    return {
      settled: true,
      reason: "x402_settled",
      paymentResponseHeader: encodeBase64Utf8(JSON.stringify(settleData)),
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      settled: false,
      reason: "settlement_unreachable",
      response: build402Response(
        ctx.tool,
        ctx.resourceUrl,
        ctx.env,
        "settlement_unreachable",
        `Payment facilitator settlement unreachable (${message}); failing closed.`,
      ),
    };
  } finally {
    clearTimeout(timer);
  }
}

export interface EvaluatePaymentGateOptions {
  request: Request;
  tool: ProofGateToolName;
  args: unknown;
  env: WorkerEnv;
  facilitatorFetchImpl?: FetchLike;
}

export async function evaluatePaymentGate(
  options: EvaluatePaymentGateOptions,
): Promise<PaymentGateResult> {
  const { request, tool, args, env } = options;
  const mode = resolvePaymentMode(env);

  if (mode === "disabled") {
    return { allowed: true, reason: "payment_disabled" };
  }

  if (isWithinFreeDemoBounds(tool, args)) {
    return { allowed: true, reason: "free_demo_tier" };
  }

  // 1. Check Bearer / X-API-Key / X-RapidAPI-Proxy-Secret if enabled
  if (mode === "api_key" || mode === "hybrid") {
    const apiKeys = extractPresentedApiKeys(request.headers);
    if (apiKeys.length > 0) {
      const ok = await hasValidApiKeyHeader(request.headers, env);
      if (ok) {
        return { allowed: true, reason: "api_key_verified" };
      }
      if (mode === "api_key") {
        return {
          allowed: false,
          reason: "invalid_api_key",
          response: new Response(
            JSON.stringify({
              error: "INVALID_API_KEY",
              reason: "invalid_api_key",
              message: "Invalid Bearer API key.",
            }),
            {
              status: 401,
              headers: {
                "Content-Type": "application/json; charset=utf-8",
                "WWW-Authenticate": 'Bearer realm="proofgate-mcp"',
                "Cache-Control": "no-store",
                "Access-Control-Allow-Origin": "*",
              },
            },
          ),
        };
      }
    } else if (mode === "api_key") {
      return {
        allowed: false,
        reason: "missing_api_key",
        response: new Response(
          JSON.stringify({
            error: "MISSING_API_KEY",
            reason: "missing_api_key",
            message: "Valid Bearer API key required for this tool or volume.",
          }),
          {
            status: 401,
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              "WWW-Authenticate": 'Bearer realm="proofgate-mcp"',
              "Cache-Control": "no-store",
              "Access-Control-Allow-Origin": "*",
            },
          },
        ),
      };
    }
  }

  // 2. Check x402 v2 PAYMENT-SIGNATURE header if enabled
  if (mode === "x402" || mode === "hybrid") {
    const paymentHeader = extractPaymentHeader(request.headers);
    if (!paymentHeader) {
      return {
        allowed: false,
        reason: "payment_header_missing",
        response: build402Response(
          tool,
          request.url,
          env,
          "payment_header_missing",
          `Payment required ($${PRICING_CATALOG[tool].priceUsd} USD) or valid API key.`,
        ),
      };
    }

    const facilitatorUrl = (env.PROOFGATE_X402_FACILITATOR_URL ?? "").trim().replace(/\/$/, "");
    const payTo = (env.PROOFGATE_X402_PAY_TO ?? "").trim();
    if (!facilitatorUrl || !payTo) {
      return {
        allowed: false,
        reason: "x402_misconfigured",
        response: build402Response(
          tool,
          request.url,
          env,
          "x402_misconfigured",
          "x402 facilitator or payTo address is not configured; failing closed.",
        ),
      };
    }

    const paymentRequirements = buildPaymentRequiredPayload(
      tool,
      request.url,
      env,
      "Payment verification",
    ).accepts[0];

    const decoded = decodeAndValidatePaymentSignature(paymentHeader, paymentRequirements);
    if (!decoded.ok) {
      return {
        allowed: false,
        reason: "payment_header_invalid",
        response: build402Response(
          tool,
          request.url,
          env,
          "payment_header_invalid",
          decoded.error,
        ),
      };
    }

    const paymentPayload = decoded.paymentPayload;
    const fetchImpl = options.facilitatorFetchImpl ?? globalThis.fetch;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8_000);

    try {
      const verifyResponse = await fetchImpl(`${facilitatorUrl}/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          x402Version: 2,
          paymentPayload,
          paymentRequirements,
        }),
        signal: controller.signal,
      });

      if (!verifyResponse.ok) {
        return {
          allowed: false,
          reason: "facilitator_rejected",
          response: build402Response(
            tool,
            request.url,
            env,
            "facilitator_rejected",
            `Payment facilitator rejected verification with HTTP ${verifyResponse.status}.`,
          ),
        };
      }

      const verifyData = (await verifyResponse.json()) as {
        isValid?: boolean;
        invalidReason?: string;
      };

      if (verifyData?.isValid !== true) {
        return {
          allowed: false,
          reason: "payment_invalid",
          response: build402Response(
            tool,
            request.url,
            env,
            "payment_invalid",
            verifyData?.invalidReason
              ? `Payment verification failed: ${verifyData.invalidReason}`
              : "Payment signature could not be verified by facilitator.",
          ),
        };
      }

      return {
        allowed: true,
        reason: "x402_verified",
        settlement: {
          facilitatorUrl,
          paymentPayload,
          paymentRequirements,
          tool,
          resourceUrl: request.url,
          env,
          facilitatorFetchImpl: options.facilitatorFetchImpl,
        },
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return {
        allowed: false,
        reason: "facilitator_unreachable",
        response: build402Response(
          tool,
          request.url,
          env,
          "facilitator_unreachable",
          `Payment facilitator unreachable (${message}); failing closed.`,
        ),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    allowed: false,
    reason: "unauthorized",
    response: build402Response(
      tool,
      request.url,
      env,
      "unauthorized",
      "Payment or valid credentials required.",
    ),
  };
}
