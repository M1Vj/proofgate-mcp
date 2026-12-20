import { expect, test } from "bun:test";
import path from "node:path";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const USAGE_ERROR = "Error: this subcommand takes no arguments.\n";
const INITIALIZE = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }) + "\n";

async function cli(args: string[]) {
  const proc = Bun.spawn(["bun", "apps/cli/src/cli.ts", ...args], {
    cwd: REPO_ROOT,
    stdin: new TextEncoder().encode(INITIALIZE),
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { stdout, stderr, exitCode };
}

for (const command of ["list-tools", "mcp-stdio"]) {
  test(command + " rejects an extra flag and help with extra operands", async () => {
    for (const args of [["--not-a-proofgate-option"], ["--help", "extra"], ["extra", "-h"]]) {
      expect(await cli([command, ...args])).toEqual({
        exitCode: 2,
        stdout: "",
        stderr: USAGE_ERROR,
      });
    }
  });
}

test("no-operand CLI commands still respond to bare invocations", async () => {
  const tools = await cli(["list-tools"]);
  expect(tools.exitCode).toBe(0);
  expect(tools.stderr).toBe("");
  expect(Array.isArray(JSON.parse(tools.stdout))).toBe(true);

  const stdio = await cli(["mcp-stdio"]);
  expect(stdio.exitCode).toBe(0);
  expect(stdio.stderr).toBe("");
  expect(JSON.parse(stdio.stdout.trim())).toMatchObject({ id: 1, result: {} });
});
