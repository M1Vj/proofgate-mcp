import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildReceipt } from "../packages/core/src/receipt.ts";

test("runs the reviewed README command against saved synthetic receipts", async () => {
  const readme = await readFile(new URL("../README.md", import.meta.url), "utf8");
  const parts = readme.split(/^### Check a saved receipt offline\n/m);
  expect(parts).toHaveLength(2);
  const section = parts[1]!.split(/^## /m)[0]!;
  const source = section.match(/^```sh\nbun -e '(\n[^']*?\n)'\n```$/m)?.[1];
  if (!source) throw new Error("Expected the documented single-quoted Bun command");
  expect(createHash("sha256").update(source).digest("hex")).toBe(
    "e8874feea5bf8fc93b99058509d978afe61e4e1647a75a30e310f61c16f6104f",
  );

  const receipt = await buildReceipt({
    tool: "verify_claim_grounding", target: { id: "synthetic" }, summary: "Synthetic receipt",
    findings: [], notTested: [], baselineInput: { timestamp_utc: "2026-12-07T00:00:00.000Z" },
  });
  const cases = [
    [JSON.stringify(receipt), 0, "Receipt hash matches", ""],
    [JSON.stringify({ ...receipt, summary: "Edited without rehashing" }), 1, "Receipt hash mismatch", ""],
    ["{", 2, "", "Could not read a proofgate_receipt_v1 JSON receipt"],
  ] as const;

  const cwd = await mkdtemp(join(tmpdir(), "proofgate-readme-"));
  try {
    const core = join(cwd, "packages", "core", "src");
    await mkdir(core, { recursive: true });
    for (const name of ["receipt.ts", "types.ts"]) {
      await copyFile(new URL("../packages/core/src/" + name, import.meta.url), join(core, name));
    }
    for (const [input, expectedCode, expectedOut, expectedErr] of cases) {
      await writeFile(join(cwd, "receipt.json"), input, "utf8");
      const child = Bun.spawn([process.execPath, "-e", source], {
        cwd, env: {}, stdin: "ignore", stdout: "pipe", stderr: "pipe",
      });
      const timeout = setTimeout(() => child.kill(), 2500);
      try {
        const [code, stdout, stderr] = await Promise.all([
          child.exited, new Response(child.stdout).text(), new Response(child.stderr).text(),
        ]);
        expect([code, stdout.trim(), stderr.trim()]).toEqual([expectedCode, expectedOut, expectedErr]);
      } finally {
        clearTimeout(timeout);
      }
    }
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
}, 10000);
