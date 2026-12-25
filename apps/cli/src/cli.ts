#!/usr/bin/env bun
import {
  PROOFGATE_SERVER_INFO,
  ProofGateError,
  TOOL_DEFINITIONS,
  handleMcpRequest,
  isProofGateToolName,
  runTool,
  type FetchLike,
  type ProofGateToolName,
  type ResolveHostIpsFn,
} from "../../../packages/core/src/index.ts";
import { createGuardedFetch } from "./guardedFetch.ts";

const TOOL_ALIASES: Record<string, ProofGateToolName> = {
  "claim-grounding": "verify_claim_grounding",
  "email-auth": "verify_email_auth",
  "web-release": "verify_web_release",
  "hreflang-live": "verify_hreflang_live",
  "merchant-feed": "verify_merchant_feed",
};

function resolveToolName(raw: string): ProofGateToolName | null {
  if (isProofGateToolName(raw)) return raw;
  return Object.hasOwn(TOOL_ALIASES, raw) ? TOOL_ALIASES[raw] ?? null : null;
}

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  readFile: (path: string) => Promise<string>;
  fetchImpl?: FetchLike;
  resolveHostIps?: ResolveHostIpsFn;
}

const NO_ARGUMENTS = "Error: this subcommand takes no arguments.\n";

const USAGE_TEXT = `ProofGate MCP CLI v${PROOFGATE_SERVER_INFO.version}

Usage:
  proofgate verify <tool> [--input <file.json> | --json '<json>'] [--baseline <receipt.json>] [--pretty]
  proofgate mcp-stdio
  proofgate list-tools

Tools:
  verify_claim_grounding (alias: claim-grounding)
  verify_email_auth      (alias: email-auth)
  verify_web_release     (alias: web-release)
  verify_hreflang_live   (alias: hreflang-live)
  verify_merchant_feed   (alias: merchant-feed)

Exit codes:
  0  Verification passed
  1  Verification failed or partial
  2  Input, usage, SSRF, or operational fetch error
`;

export async function runCli(argv: string[], io: CliIo): Promise<number> {
  const [command, ...rest] = argv;

  if (!command || command === "-h" || command === "--help" || command === "help") {
    io.stdout(USAGE_TEXT);
    return 0;
  }

  if ((command === "verify" || command === "list-tools" || command === "mcp-stdio") &&
      rest.length === 1 && (rest[0] === "-h" || rest[0] === "--help")) {
    io.stdout(USAGE_TEXT);
    return 0;
  }

  if (command === "list-tools") {
    if (rest.length > 0) {
      io.stderr(NO_ARGUMENTS);
      return 2;
    }
    io.stdout(`${JSON.stringify(TOOL_DEFINITIONS, null, 2)}\n`);
    return 0;
  }

  if (command === "verify") {
    const rawTool = rest[0];
    if (!rawTool) {
      io.stderr("Error: missing tool name. Run 'proofgate --help' for usage.\n");
      return 2;
    }

    const toolName = resolveToolName(rawTool);
    if (!toolName) {
      io.stderr(`Error: unknown tool '${rawTool}'.\n`);
      return 2;
    }

    const flags = new Set(["--input", "--json", "--baseline", "--pretty"]);
    let inputPath: string | null = null;
    let inlineJson: string | null = null;
    let baselinePath: string | null = null;
    let pretty = false;

    for (let i = 1; i < rest.length; i++) {
      const arg = rest[i]!;
      if (
        (arg === "--input" && inputPath !== null) ||
        (arg === "--json" && inlineJson !== null) ||
        (arg === "--baseline" && baselinePath !== null)
      ) {
        io.stderr(`Error: specify ${arg} only once.\n`);
        return 2;
      }
      if (arg === "--input") {
        inputPath = rest[++i] ?? null;
        if (!inputPath || flags.has(inputPath)) {
          io.stderr("Error: --input requires a file path.\n");
          return 2;
        }
      } else if (arg === "--json") {
        inlineJson = rest[++i] ?? null;
        if (inlineJson === null || flags.has(inlineJson)) {
          io.stderr("Error: --json requires a JSON payload string.\n");
          return 2;
        }
      } else if (arg === "--baseline") {
        baselinePath = rest[++i] ?? null;
        if (!baselinePath || flags.has(baselinePath)) {
          io.stderr("Error: --baseline requires a receipt JSON file path.\n");
          return 2;
        }
      } else if (arg === "--pretty") {
        pretty = true;
      } else {
        io.stderr(`Error: unrecognized flag '${arg}'.\n`);
        return 2;
      }
    }

    if ((inputPath === null) === (inlineJson === null)) {
      io.stderr("Error: specify exactly one of --input <file.json> or --json '<json>'.\n");
      return 2;
    }

    let parsedArgs: Record<string, unknown>;
    try {
      const rawJson = inputPath ? await io.readFile(inputPath) : inlineJson!;
      const value = JSON.parse(rawJson);
      if (!value || typeof value !== "object" || Array.isArray(value)) {
        io.stderr("Error: input JSON must be an object.\n");
        return 2;
      }
      parsedArgs = { ...(value as Record<string, unknown>) };
    } catch (error) {
      io.stderr(`Error reading/parsing input JSON: ${error instanceof Error ? error.message : String(error)}\n`);
      return 2;
    }

    if (baselinePath) {
      if (Object.hasOwn(parsedArgs, "baseline_finding_ids") || Object.hasOwn(parsedArgs, "baseline_receipt")) {
        io.stderr("Error: --baseline cannot be combined with baseline_finding_ids or baseline_receipt in the input JSON.\n");
        return 2;
      }
      try {
        const baselineRaw = await io.readFile(baselinePath);
        const baselineParsed = JSON.parse(baselineRaw);
        if (!Array.isArray(baselineParsed?.findings)) {
          io.stderr("Error: --baseline JSON must contain a top-level findings array.\n");
          return 2;
        }
        if (isProofGateToolName(baselineParsed.tool) && baselineParsed.tool !== toolName) {
          io.stderr(`Error: --baseline is for ${baselineParsed.tool}, but this command runs ${toolName}.\n`);
          return 2;
        }
        parsedArgs["baseline_receipt"] = baselineParsed;
      } catch (error) {
        io.stderr(
          `Error reading/parsing baseline JSON: ${error instanceof Error ? error.message : String(error)}\n`,
        );
        return 2;
      }
    }

    try {
      const fetchImpl = io.fetchImpl ?? createGuardedFetch();
      const receipt = await runTool(toolName, parsedArgs, {
        fetchImpl,
        resolveHostIps: io.resolveHostIps,
      });
      io.stdout(`${JSON.stringify(receipt, null, pretty ? 2 : 0)}\n`);
      return receipt.status === "pass" ? 0 : 1;
    } catch (error) {
      if (error instanceof ProofGateError) {
        io.stderr(`Error [${error.code}]: ${error.message}\n`);
        return 2;
      }
      io.stderr(`Unexpected error: ${error instanceof Error ? error.message : String(error)}\n`);
      return 2;
    }
  }

  if (command === "mcp-stdio") {
    if (rest.length > 0) {
      io.stderr(NO_ARGUMENTS);
      return 2;
    }
    return runMcpStdio(io);
  }

  io.stderr(`Error: unknown command '${command}'. Run 'proofgate --help' for usage.\n`);
  return 2;
}

export async function processMcpStdioLines(
  lines: AsyncIterable<string> | Iterable<string>,
  writeLine: (line: string) => void,
  fetchImpl?: FetchLike,
  resolveHostIps?: ResolveHostIpsFn,
): Promise<void> {
  const effectiveFetch = fetchImpl ?? createGuardedFetch();
  for await (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      writeLine(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: line is not valid JSON" },
        }),
      );
      continue;
    }

    const response = await handleMcpRequest(parsed, { fetchImpl: effectiveFetch, resolveHostIps });
    if (response !== null) {
      writeLine(JSON.stringify(response));
    }
  }
}

async function runMcpStdio(io: CliIo): Promise<number> {
  const decoder = new TextDecoder();
  let buffer = "";

  async function* readLines(): AsyncGenerator<string> {
    const reader = Bun.stdin.stream().getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        buffer += decoder.decode(value, { stream: true });
        let newlineIdx = buffer.indexOf("\n");
        while (newlineIdx !== -1) {
          yield buffer.slice(0, newlineIdx);
          buffer = buffer.slice(newlineIdx + 1);
          newlineIdx = buffer.indexOf("\n");
        }
      }
    } finally {
      reader.releaseLock();
    }
    if (buffer.trim()) {
      yield buffer;
    }
  }

  await processMcpStdioLines(
    readLines(),
    (line) => io.stdout(`${line}\n`),
    io.fetchImpl,
    io.resolveHostIps,
  );
  return 0;
}

if (import.meta.main) {
  const code = await runCli(process.argv.slice(2), {
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
    readFile: (path) => Bun.file(path).text(),
  });
  process.exit(code);
}
