import { expect, test } from "bun:test";
import { fileURLToPath } from "node:url";
import { runCli } from "../apps/cli/src/cli.ts";

test("rejects inherited verifier names before reading input", async () => {
  for (const spelling of ["toString", "valueOf", "unknown-verifier"]) {
    let reads = 0;
    let stdout = "";
    let stderr = "";

    const code = await runCli(["verify", spelling, "--input", "fixture.json"], {
      stdout: (text) => { stdout += text; },
      stderr: (text) => { stderr += text; },
      readFile: async () => {
        reads++;
        throw new Error("The unknown verifier tried to read input.");
      },
      fetchImpl: async () => { throw new Error("Unexpected network request."); },
    });

    expect(code).toBe(2);
    expect(reads).toBe(0);
    expect(stdout).toBe("");
    expect(stderr).toBe(`Error: unknown tool '${spelling}'.\n`);
  }
});

test.skipIf(process.platform === "win32")("runs root help through the executable CLI entry", async () => {
  const entry = fileURLToPath(new URL("../apps/cli/src/cli.ts", import.meta.url));
  const proc = Bun.spawn([entry, "--help"], { stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);

  expect(code).toBe(0);
  expect(stdout).toContain("Usage:");
  expect(stderr).toBe("");
});
