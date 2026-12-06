import type {
  BaselineDiff,
  BaselineInput,
  FindingSeverity,
  NotTestedItem,
  ProofGateFinding,
  ProofGateReceiptV1,
  ProofGateStatus,
  ProofGateToolName,
} from "./types.ts";

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  error: 0,
  warning: 1,
  info: 2,
};

function serializeCanonicalJson(value: unknown): string | undefined {
  if (value === null) {
    return "null";
  }

  if (typeof value === "object" && typeof (value as { toJSON?: unknown }).toJSON === "function") {
    return serializeCanonicalJson((value as { toJSON: () => unknown }).toJSON());
  }

  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      return Number.isFinite(value) ? JSON.stringify(value) : "null";
    case "string":
      return JSON.stringify(value);
    case "undefined":
    case "function":
    case "symbol":
      return undefined;
    case "bigint":
      throw new TypeError("Do not know how to serialize a BigInt");
    case "object": {
      if (Array.isArray(value)) {
        const items: string[] = [];
        for (let i = 0; i < value.length; i++) {
          const serialized = serializeCanonicalJson(value[i]);
          items.push(serialized === undefined ? "null" : serialized);
        }
        return `[${items.join(",")}]`;
      }

      const record = value as Record<string, unknown>;
      const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const parts: string[] = [];
      for (const key of keys) {
        const serialized = serializeCanonicalJson(record[key]);
        if (serialized !== undefined) {
          parts.push(`${JSON.stringify(key)}:${serialized}`);
        }
      }
      return `{${parts.join(",")}}`;
    }
  }
}

export function canonicalizeJson(value: unknown): string {
  const result = serializeCanonicalJson(value);
  return result === undefined ? "null" : result;
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  const view = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < view.length; i++) {
    hex += view[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function computeBaselineDiff(
  currentFindingIds: readonly string[],
  baselineFindingIds: readonly string[],
): BaselineDiff {
  const currentSet = new Set(currentFindingIds);
  const baselineSet = new Set(baselineFindingIds);

  const added: string[] = [];
  const open: string[] = [];
  const resolved: string[] = [];

  for (const id of currentSet) {
    if (baselineSet.has(id)) {
      open.push(id);
    } else {
      added.push(id);
    }
  }
  for (const id of baselineSet) {
    if (!currentSet.has(id)) {
      resolved.push(id);
    }
  }

  added.sort();
  open.sort();
  resolved.sort();

  return { new: added, open, resolved };
}

export function extractBaselineFindingIds(input?: BaselineInput): string[] | undefined {
  if (!input) {
    return undefined;
  }
  if (Array.isArray(input.baseline_finding_ids)) {
    return input.baseline_finding_ids.filter((id): id is string => typeof id === "string");
  }
  if (input.baseline_receipt && Array.isArray(input.baseline_receipt.findings)) {
    return input.baseline_receipt.findings
      .map((finding) => finding?.id)
      .filter((id): id is string => typeof id === "string");
  }
  return undefined;
}

export function sortFindings(findings: readonly ProofGateFinding[]): ProofGateFinding[] {
  return [...findings].sort((a, b) => {
    const rankDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (rankDiff !== 0) return rankDiff;
    if (a.id !== b.id) return a.id < b.id ? -1 : 1;
    if (a.locator !== b.locator) return a.locator < b.locator ? -1 : 1;
    return a.message < b.message ? -1 : a.message > b.message ? 1 : 0;
  });
}

export interface BuildReceiptParams {
  tool: ProofGateToolName;
  target: unknown;
  status?: ProofGateStatus;
  hasPartialFailure?: boolean;
  summary: string;
  findings: ProofGateFinding[];
  notTested: NotTestedItem[];
  baselineInput?: BaselineInput;
}

export async function buildReceipt(params: BuildReceiptParams): Promise<ProofGateReceiptV1> {
  const findings = sortFindings(params.findings);
  const hasErrors = findings.some((finding) => finding.severity === "error");
  const status: ProofGateStatus =
    params.status ?? (hasErrors ? "fail" : params.hasPartialFailure ? "partial" : "pass");

  const timestampUtc = params.baselineInput?.timestamp_utc ?? new Date().toISOString();
  const targetHash = await sha256Hex(canonicalizeJson(params.target));

  const baselineIds = extractBaselineFindingIds(params.baselineInput);
  const diffVsBaseline: BaselineDiff | null =
    baselineIds !== undefined
      ? computeBaselineDiff(
          findings.map((finding) => finding.id),
          baselineIds,
        )
      : null;

  const unsignedReceipt: Omit<ProofGateReceiptV1, "receipt_sha256"> = {
    schema_version: "proofgate_receipt_v1",
    tool: params.tool,
    timestamp_utc: timestampUtc,
    target_hash: targetHash,
    status,
    summary: params.summary,
    findings,
    diff_vs_baseline: diffVsBaseline,
    not_tested: params.notTested,
  };

  const receiptSha256 = await sha256Hex(canonicalizeJson(unsignedReceipt));

  return {
    ...unsignedReceipt,
    receipt_sha256: receiptSha256,
  };
}

export async function verifyReceiptHash(receipt: ProofGateReceiptV1): Promise<boolean> {
  const { receipt_sha256: providedHash, ...unsignedReceipt } = receipt;
  if (typeof providedHash !== "string" || !/^[a-f0-9]{64}$/.test(providedHash)) {
    return false;
  }
  const computed = await sha256Hex(canonicalizeJson(unsignedReceipt));
  return constantTimeEqual(computed, providedHash);
}

export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}
