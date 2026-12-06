export type FindingSeverity = "error" | "warning" | "info";

export type ProofGateStatus = "pass" | "fail" | "partial";

export type ProofGateToolName =
  | "verify_claim_grounding"
  | "verify_email_auth"
  | "verify_web_release"
  | "verify_hreflang_live"
  | "verify_merchant_feed";

export interface ProofGateFinding {
  id: string;
  severity: FindingSeverity;
  locator: string;
  message: string;
  remediation: string;
}

export interface BaselineDiff {
  new: string[];
  open: string[];
  resolved: string[];
}

export interface NotTestedItem {
  item: string;
  reason: string;
}

export interface ProofGateReceiptV1 {
  schema_version: "proofgate_receipt_v1";
  tool: ProofGateToolName;
  timestamp_utc: string;
  target_hash: string;
  status: ProofGateStatus;
  summary: string;
  findings: ProofGateFinding[];
  diff_vs_baseline: BaselineDiff | null;
  not_tested: NotTestedItem[];
  receipt_sha256: string;
}

export interface BaselineInput {
  baseline_finding_ids?: string[];
  baseline_receipt?: {
    findings?: Array<{ id: string }>;
  };
  timestamp_utc?: string;
}

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export type ResolveHostIpsFn = (hostname: string, signal?: AbortSignal) => Promise<string[]>;

export interface ToolExecutionOptions {
  fetchImpl?: FetchLike;
  resolveHostIps?: ResolveHostIpsFn;
}

export class ProofGateError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "ProofGateError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class InvalidInputError extends ProofGateError {
  constructor(message: string, code = "INVALID_INPUT") {
    super(code, message, 400);
    this.name = "InvalidInputError";
  }
}

export const InputValidationError = InvalidInputError;
export type InputValidationError = InvalidInputError;

export class SsrfBlockedError extends ProofGateError {
  constructor(message: string, code = "SSRF_BLOCKED") {
    super(code, message, 403);
    this.name = "SsrfBlockedError";
  }
}

export class OperationalFetchError extends ProofGateError {
  constructor(
    message: string,
    statusCode: 502 | 504 = 502,
    code: "OPERATIONAL_FETCH_ERROR" | "OPERATIONAL_FETCH_TIMEOUT" = statusCode === 504
      ? "OPERATIONAL_FETCH_TIMEOUT"
      : "OPERATIONAL_FETCH_ERROR",
  ) {
    super(code, message, statusCode);
    this.name = "OperationalFetchError";
  }
}

export class FetchLimitError extends ProofGateError {
  constructor(code: "MAX_BYTES_EXCEEDED" | "MAX_REDIRECTS_EXCEEDED" | "FETCH_TIMEOUT", message: string) {
    super(code, message, 422);
    this.name = "FetchLimitError";
  }
}

// Tool input types

export interface ClaimGroundingSource {
  id: string;
  text: string;
}

export interface ClaimToVerify {
  claim_id?: string;
  source_id: string;
  verbatim_quote: string;
  expected_offset?: number;
}

export interface VerifyClaimGroundingInput extends BaselineInput {
  sources: ClaimGroundingSource[];
  claims: ClaimToVerify[];
  normalize_whitespace?: boolean;
}

export interface EmailAuthSnapshot {
  spf?: string[];
  dmarc?: string[];
  dkim?: Record<string, string[]>;
  spf_includes?: Record<string, string[]>;
}

export interface VerifyEmailAuthInput extends BaselineInput {
  domain: string;
  dkim_selectors?: string[];
  snapshot?: EmailAuthSnapshot;
  doh_endpoint?: string;
}

export interface FormContractSpec {
  form_id?: string;
  action?: string;
  method?: string;
  required_inputs?: string[];
}

export interface VerifyWebReleaseInput extends BaselineInput {
  url?: string;
  html?: string;
  status_code?: number;
  headers?: Record<string, string>;
  expected_canonical?: string;
  check_robots_txt?: boolean;
  check_llms_txt?: boolean;
  robots_txt_content?: string;
  llms_txt_content?: string;
  form_contract?: FormContractSpec;
}

export interface HreflangPageFixture {
  url: string;
  html: string;
  status?: number;
  headers?: Record<string, string>;
}

export interface VerifyHreflangLiveInput extends BaselineInput {
  urls?: string[];
  pages?: HreflangPageFixture[];
}

export interface VerifyMerchantFeedInput extends BaselineInput {
  tsv_content?: string;
  feed_url?: string;
  sample_head_checks?: number;
}
