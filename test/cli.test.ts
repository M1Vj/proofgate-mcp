import { describe, expect, test } from "bun:test";
import path from "node:path";
import { processMcpStdioLines, runCli } from "../apps/cli/src/cli.ts";
import { verifyReceiptHash, type ProofGateReceiptV1 } from "../packages/core/src/index.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "..");

describe("ProofGate CLI & stdio MCP server", () => {
  test("requires findings in an explicit CLI baseline file", async () => {
    const argv = [
      "verify", "claim-grounding", "--json",
      JSON.stringify({
        sources: [{ id: "s1", text: "Actual text" }],
        claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote: "Actual text" }],
      }),
      "--baseline", "baseline.json",
    ];
    for (const [raw, valid] of [
      ["{}", false],
      ['{"receipt":{"findings":[]}}', false],
      ['{"findings":[]}', true],
    ] as const) {
      let stdout = "";
      let stderr = "";
      const code = await runCli(argv, {
        readFile: async () => raw,
        stdout: (s) => { stdout += s; },
        stderr: (s) => { stderr += s; },
      });
      expect(code).toBe(valid ? 0 : 2);
      if (valid) {
        expect(JSON.parse(stdout).diff_vs_baseline).toEqual({ new: [], open: [], resolved: [] });
        expect(stderr).toBe("");
      } else {
        expect(stdout).toBe("");
        expect(stderr).toBe("Error: --baseline JSON must contain a top-level findings array.\n");
      }
    }
  });

  test("returns exit code 0 on pass, 1 on fail, 2 on SSRF/usage error, and diffs against baseline", async () => {
    const files: Record<string, string> = {};
    const makeIo = () => {
      let stdout = "";
      let stderr = "";
      return {
        io: {
          stdout: (t: string) => {
            stdout += t;
          },
          stderr: (t: string) => {
            stderr += t;
          },
          readFile: async (path: string) => {
            if (!(path in files)) throw new Error(`File not found: ${path}`);
            return files[path]!;
          },
        },
        getStdout: () => stdout,
        getStderr: () => stderr,
      };
    };

    // 1. Fail -> exit code 1
    const failRun = makeIo();
    const failCode = await runCli(
      [
        "verify",
        "claim-grounding",
        "--json",
        JSON.stringify({
          sources: [{ id: "s1", text: "Actual text" }],
          claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote: "Fake quote" }],
        }),
      ],
      failRun.io,
    );
    expect(failCode).toBe(1);
    const failReceipt = JSON.parse(failRun.getStdout()) as ProofGateReceiptV1;
    expect(failReceipt.status).toBe("fail");
    expect(await verifyReceiptHash(failReceipt)).toBe(true);
    files["baseline.json"] = failRun.getStdout();

    // 2. Pass with baseline -> exit code 0 + resolved diff
    const passRun = makeIo();
    const passCode = await runCli(
      [
        "verify",
        "claim-grounding",
        "--json",
        JSON.stringify({
          sources: [{ id: "s1", text: "Actual text" }],
          claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote: "Actual text" }],
        }),
        "--baseline",
        "baseline.json",
      ],
      passRun.io,
    );
    expect(passCode).toBe(0);
    const passReceipt = JSON.parse(passRun.getStdout()) as ProofGateReceiptV1;
    expect(passReceipt.status).toBe("pass");
    expect(passReceipt.diff_vs_baseline?.resolved).toEqual(["FABRICATED_QUOTE:c1"]);
    expect(await verifyReceiptHash(passReceipt)).toBe(true);

    // 3. SSRF blocked -> exit code 2
    const ssrfRun = makeIo();
    const ssrfCode = await runCli(
      ["verify", "web-release", "--json", JSON.stringify({ url: "http://127.0.0.1/admin" })],
      ssrfRun.io,
    );
    expect(ssrfCode).toBe(2);
    expect(ssrfRun.getStderr()).toContain("SSRF_BLOCKED");
  });

  test("processes newline-delimited JSON-RPC over stdio (including ID-less notifications and batch arrays)", async () => {
    const out: string[] = [];
    await processMcpStdioLines(
      [
        JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        JSON.stringify({ jsonrpc: "2.0", method: "ping" }),
        JSON.stringify([
          { jsonrpc: "2.0", id: 2, method: "ping" },
          { jsonrpc: "2.0", method: "notifications/initialized" },
          { jsonrpc: "2.0", id: 3, method: "tools/list" },
        ]),
      ],
      (line) => out.push(line),
    );

    expect(out.length).toBe(2);
    expect(JSON.parse(out[0]!).id).toBe(1);
    const batch = JSON.parse(out[1]!) as Array<{ id: number; result?: { tools?: unknown[] } }>;
    expect(Array.isArray(batch)).toBe(true);
    expect(batch.map((item) => item.id)).toEqual([2, 3]);
    expect(batch[1]!.result?.tools?.length).toBe(5);
  });

  test("executes real CLI subprocess cleanly", async () => {
    const proc = Bun.spawn(
      [
        "bun",
        "apps/cli/src/cli.ts",
        "verify",
        "email-auth",
        "--json",
        JSON.stringify({
          domain: "cli.example",
          snapshot: {
            spf: ["v=spf1 ip4:203.0.113.1 -all"],
            dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@cli.example"],
          },
        }),
      ],
      {
        cwd: REPO_ROOT,
        stdout: "pipe",
        stderr: "pipe",
      },
    );
    const [stdout, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      proc.exited,
    ]);
    expect(exitCode).toBe(0);
    const receipt = JSON.parse(stdout) as ProofGateReceiptV1;
    expect(receipt.status).toBe("pass");
    expect(await verifyReceiptHash(receipt)).toBe(true);
  });

  test("executes real mcp-stdio subprocess end-to-end", async () => {
    const input =
      [
        JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      ].join("\n") + "\n";

    const proc = Bun.spawn(["bun", "apps/cli/src/cli.ts", "mcp-stdio"], {
      cwd: REPO_ROOT,
      stdin: new TextEncoder().encode(input),
      stdout: "pipe",
      stderr: "pipe",
    });

    const [stdout, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      proc.exited,
    ]);
    expect(exitCode).toBe(0);
    const lines = stdout.trim().split("\n").map((line) => JSON.parse(line));
    expect(lines.length).toBe(2);
    expect(lines[0].result.serverInfo.name).toBe("proofgate-mcp");
    expect(lines[1].result.tools.length).toBe(5);
  });
});
