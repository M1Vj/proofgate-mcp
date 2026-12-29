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

  test("rejects both input sources before any I/O, even when inline JSON is empty", async () => {
    for (const flags of [
      ["--input", "fictional.json", "--json", ""],
      ["--json", "", "--input", "fictional.json"],
    ]) {
      let reads = 0;
      let fetches = 0;
      let stdout = "";
      let stderr = "";
      const exit = await runCli(["verify", "claim-grounding", ...flags], {
        stdout: (text) => { stdout += text; },
        stderr: (text) => { stderr += text; },
        readFile: async () => {
          reads += 1;
          throw new Error("Unexpected file read");
        },
        fetchImpl: async () => {
          fetches += 1;
          throw new Error("Unexpected network request");
        },
      });
      expect(exit).toBe(2);
      expect(reads).toBe(0);
      expect(fetches).toBe(0);
      expect(stdout).toBe("");
      expect(stderr).toContain("specify exactly one of --input");
    }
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

  test("does not consume a recognized option as an omitted operand", async () => {
    const input = JSON.stringify({
      sources: [{ id: "s1", text: "Fictional quote" }],
      claims: [{ claim_id: "c1", source_id: "s1", verbatim_quote: "Fictional" }],
    });
    function fixture(content: string) {
      const reads: string[] = [];
      let stdout = "";
      let stderr = "";
      let fetches = 0;
      return {
        io: {
          stdout: (text: string) => { stdout += text; },
          stderr: (text: string) => { stderr += text; },
          readFile: async (file: string) => { reads.push(file); return content; },
          fetchImpl: async () => {
            fetches += 1;
            throw new Error("Unexpected network request");
          },
        },
        result: () => ({ reads, stdout, stderr, fetches }),
      };
    }
    const literal = fixture(input);
    expect(await runCli(["verify", "claim-grounding", "--input", "./--pretty"], literal.io)).toBe(0);
    expect(literal.result().reads).toEqual(["./--pretty"]);
    expect(literal.result().fetches).toBe(0);
    const baseline = literal.result().stdout;

    for (const [flags, content, reason] of [
      [["--input", "--pretty"], input, "--input requires a file path"],
      [["--input", "--json", input], input, "--input requires a file path"],
      [["--json", "--json", input], input, "--json requires a JSON payload string"],
      [["--json", input, "--baseline", "--pretty"], baseline, "--baseline requires a receipt JSON file path"],
    ] as const) {
      const attempt = fixture(content);
      expect(await runCli(["verify", "claim-grounding", ...flags], attempt.io)).toBe(2);
      const { reads, stdout, stderr, fetches } = attempt.result();
      expect(reads).toEqual([]);
      expect(stdout).toBe("");
      expect(fetches).toBe(0);
      expect(stderr).toContain(reason);
    }

    const literalBaseline = fixture(baseline);
    expect(await runCli(
      ["verify", "claim-grounding", "--json", input, "--baseline", "./--pretty", "--pretty"],
      literalBaseline.io,
    )).toBe(0);
    expect(literalBaseline.result().reads).toEqual(["./--pretty"]);
    expect(literalBaseline.result().fetches).toBe(0);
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
    let stderrBytes = 0;
    const [stdout, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      proc.exited,
      proc.stderr.pipeTo(new WritableStream<Uint8Array>({
        write(chunk) {
          stderrBytes = Math.min(1_000_000, stderrBytes + chunk.byteLength);
        },
      })),
    ]);
    if (exitCode !== 0) {
      throw new Error(`CLI subprocess exited ${exitCode} after draining ${stderrBytes} stderr bytes (count capped).`);
    }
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

  test("prints help without starting a CLI subcommand", async () => {
    const finiteStdin = new TextEncoder().encode(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }) + "\n",
    );
    for (const command of ["verify", "list-tools", "mcp-stdio"]) {
      for (const flag of ["-h", "--help"]) {
        const proc = Bun.spawn(["bun", "apps/cli/src/cli.ts", command, flag], {
          cwd: REPO_ROOT,
          stdin: finiteStdin,
          stdout: "pipe",
          stderr: "pipe",
        });
        const [stdout, stderr, exitCode] = await Promise.all([
          new Response(proc.stdout).text(),
          new Response(proc.stderr).text(),
          proc.exited,
        ]);
        expect(exitCode).toBe(0);
        expect(stderr).toBe("");
        expect(stdout.startsWith("ProofGate MCP CLI")).toBe(true);
        expect(stdout).toContain("Usage:");
        expect(stdout).not.toContain("jsonrpc");
      }
    }
  });
});
