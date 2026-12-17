import { expect, test } from "bun:test";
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
