import { describe, expect, test } from "bun:test";
import {
  InvalidInputError,
  OperationalFetchError,
  verifyEmailAuth,
  verifyReceiptHash,
  type FetchLike,
} from "../packages/core/src/index.ts";

function makeMockDohFetch(zones: Record<string, string[]>): FetchLike {
  return async (input) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    const name = (url.searchParams.get("name") ?? "").toLowerCase();
    const records = zones[name] ?? [];
    const body = {
      Status: records.length > 0 ? 0 : 3,
      Answer: records.map((txt) => ({ type: 16, data: `"${txt}"` })),
    };
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { "Content-Type": "application/dns-json" },
    });
  };
}

describe("verify_email_auth", () => {
  test("rejects duplicate offline DKIM selector keys in either property order", async () => {
    const record = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A";
    let requests = 0;
    const fetchImpl: FetchLike = async () => {
      requests++;
      throw new Error("Offline snapshots must not fetch");
    };
    const input = {
      domain: "snapshot.example",
      dkim_selectors: ["keyone"],
      timestamp_utc: "2026-01-01T00:00:00.000Z",
    };
    const duplicates: Record<string, string[]>[] = [
      { KeyOne: [record], KEYONE: [] },
      { KEYONE: [], KeyOne: [record] },
      { keyone: [], KeyOne: [record] },
      { KeyOne: [record], keyone: [] },
    ];
    for (const dkim of duplicates) {
      try {
        await verifyEmailAuth({ ...input, snapshot: { dkim } }, { fetchImpl });
        expect.unreachable("Expected duplicate DKIM keys to be rejected");
      } catch (error) {
        expect(error).toBeInstanceOf(InvalidInputError);
        expect((error as Error).message).toBe("snapshot.dkim contains duplicate case-insensitive selector keys");
      }
    }

    const snapshot = { spf: ["v=spf1 -all"], dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@snapshot.example"] };
    const mixed = await verifyEmailAuth({
      ...input, snapshot: { ...snapshot, dkim: { KeyOne: [record], Another: [] } },
    }, { fetchImpl });
    const lower = await verifyEmailAuth({
      ...input, snapshot: { ...snapshot, dkim: { keyone: [record], another: [] } },
    }, { fetchImpl });
    expect(mixed.findings.some((finding) => finding.id === "DKIM_SELECTOR_MISSING:keyone")).toBe(false);
    expect(mixed.findings).toEqual(lower.findings);
    expect(await verifyReceiptHash(mixed)).toBe(true);
    expect(await verifyReceiptHash(lower)).toBe(true);

    const protoMixed = await verifyEmailAuth({
      ...input,
      dkim_selectors: ["constructor"],
      snapshot: { ...snapshot, dkim: { Constructor: [record] } },
    }, { fetchImpl });
    expect(protoMixed.status).toBe("pass");
    expect(protoMixed.findings).toEqual([]);
    expect(await verifyReceiptHash(protoMixed)).toBe(true);

    const protoMissing = await verifyEmailAuth({
      ...input,
      dkim_selectors: ["constructor"],
      snapshot: { ...snapshot, dkim: {} },
    }, { fetchImpl });
    expect(protoMissing.findings.map((finding) => finding.id)).toEqual(["DKIM_SELECTOR_MISSING:constructor"]);
    expect(await verifyReceiptHash(protoMissing)).toBe(true);

    expect(requests).toBe(0);
  });

  test("Healthy -> Targeted Fault -> Restored in offline snapshot mode", async () => {
    // 1. Healthy
    const healthy = await verifyEmailAuth({
      domain: "acme.example",
      dkim_selectors: ["s1"],
      snapshot: {
        spf: ["v=spf1 include:_spf.mailer.example -all"],
        spf_includes: {
          "_spf.mailer.example": ["v=spf1 ip4:203.0.113.10 -all"],
        },
        dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@acme.example"],
        dkim: {
          s1: ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"],
        },
      },
    });

    expect(healthy.status).toBe("pass");
    expect(healthy.findings).toEqual([]);
    expect(healthy.not_tested.some((n) => n.item.includes("Unchecked DKIM selectors"))).toBe(true);
    expect(await verifyReceiptHash(healthy)).toBe(true);

    // 2. Targeted Fault (+all, missing DKIM s1, DMARC p=none without rua)
    const faulted = await verifyEmailAuth({
      domain: "acme.example",
      dkim_selectors: ["s1"],
      snapshot: {
        spf: ["v=spf1 +all"],
        dmarc: ["v=DMARC1; p=none"],
        dkim: {},
      },
      baseline_receipt: healthy,
    });

    expect(faulted.status).toBe("fail");
    expect(faulted.findings.map((f) => f.id)).toEqual([
      "DKIM_SELECTOR_MISSING:s1",
      "SPF_PERMISSIVE_ALL",
      "DMARC_MISSING_RUA",
      "DMARC_POLICY_NONE",
    ]);
    expect(faulted.diff_vs_baseline?.new).toEqual([
      "DKIM_SELECTOR_MISSING:s1",
      "DMARC_MISSING_RUA",
      "DMARC_POLICY_NONE",
      "SPF_PERMISSIVE_ALL",
    ]);

    // 3. Restored
    const restored = await verifyEmailAuth({
      domain: "acme.example",
      dkim_selectors: ["s1"],
      snapshot: {
        spf: ["v=spf1 include:_spf.mailer.example -all"],
        spf_includes: {
          "_spf.mailer.example": ["v=spf1 ip4:203.0.113.10 -all"],
        },
        dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@acme.example"],
        dkim: {
          s1: ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"],
        },
      },
      baseline_receipt: faulted,
    });

    expect(restored.status).toBe("pass");
    expect(restored.findings).toEqual([]);
    expect(restored.diff_vs_baseline).toEqual({
      new: [],
      open: [],
      resolved: [
        "DKIM_SELECTOR_MISSING:s1",
        "DMARC_MISSING_RUA",
        "DMARC_POLICY_NONE",
        "SPF_PERMISSIVE_ALL",
      ],
    });
    expect(await verifyReceiptHash(restored)).toBe(true);
  });

  test("rejects duplicate requested DKIM selectors without changing unique selector spelling", async () => {
    let requests = 0;
    const fetchImpl: FetchLike = async () => {
      requests++;
      throw new Error("Offline snapshots must not fetch");
    };
    const run = (dkim_selectors: string[]) => verifyEmailAuth({
      domain: "selectors.example",
      timestamp_utc: "2026-01-01T00:00:00.000Z",
      dkim_selectors,
      snapshot: {},
    }, { fetchImpl });

    for (const selectors of [
      ["keyone", "keyone"],
      ["keyone", " keyone "],
      ["KeyOne", "keyone"],
      ["keyone", "KEYONE"],
    ]) {
      await expect(run(selectors)).rejects.toThrow("Duplicate DKIM selector at dkim_selectors[1]");
    }

    const receipt = await run([" KeyOne ", "Other"]);
    expect(receipt.findings.filter((finding) => finding.id.startsWith("DKIM_SELECTOR_MISSING:"))
      .map((finding) => finding.id)).toEqual(["DKIM_SELECTOR_MISSING:KeyOne", "DKIM_SELECTOR_MISSING:Other"]);
    expect(await verifyReceiptHash(receipt)).toBe(true);
    expect(requests).toBe(0);
  });

  test("detects RFC 7208 >10 DNS lookup limit, SPF include cycles, and works over live DoH", async () => {
    const fetchImpl = makeMockDohFetch({
      "cycle.example": ["v=spf1 include:b.example a mx ptr a:one.example a:two.example a:three.example a:four.example a:five.example a:six.example -all"],
      "b.example": ["v=spf1 include:cycle.example include:c.example -all"],
      "c.example": ["v=spf1 a -all"],
      "_dmarc.cycle.example": ["v=DMARC1; p=quarantine; rua=mailto:dmarc@cycle.example"],
      "sel1._domainkey.cycle.example": ["v=DKIM1; k=rsa; p="],
    });

    const receipt = await verifyEmailAuth(
      {
        domain: "cycle.example",
        dkim_selectors: ["sel1"],
      },
      { fetchImpl },
    );

    expect(receipt.status).toBe("fail");
    const ids = receipt.findings.map((f) => f.id);
    expect(ids).toContain("SPF_INCLUDE_CYCLE:b.example->cycle.example");
    expect(ids).toContain("SPF_LOOKUP_LIMIT_EXCEEDED");
    expect(ids).toContain("DKIM_KEY_REVOKED:sel1");
    expect(await verifyReceiptHash(receipt)).toBe(true);
  });

  test("flags multiple SPF records, ?all neutral, and missing DMARC", async () => {
    const multi = await verifyEmailAuth({
      domain: "dup.example",
      snapshot: {
        spf: ["v=spf1 ip4:198.51.100.1 -all", "v=spf1 ip4:198.51.100.2 -all"],
        dmarc: [],
      },
    });
    expect(multi.status).toBe("fail");
    expect(multi.findings.map((f) => f.id)).toEqual(["DMARC_MISSING", "SPF_MULTIPLE_RECORDS"]);

    const neutral = await verifyEmailAuth({
      domain: "neutral.example",
      snapshot: {
        spf: ["v=spf1 ip4:198.51.100.1 ?all"],
        dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@neutral.example"],
      },
    });
    expect(neutral.status).toBe("pass");
    expect(neutral.findings.map((f) => f.id)).toEqual(["SPF_NEUTRAL_ALL"]);
  });

  test("allows diamond-shared SPF includes without false cycle while catching true cycles", async () => {
    // Diamond include: diamond.example -> a.example & b.example -> shared.example (valid DAG, NOT a cycle)
    const diamond = await verifyEmailAuth({
      domain: "diamond.example",
      snapshot: {
        spf: ["v=spf1 include:a.example include:b.example -all"],
        spf_includes: {
          "a.example": ["v=spf1 include:shared.example -all"],
          "b.example": ["v=spf1 include:shared.example -all"],
          "shared.example": ["v=spf1 ip4:203.0.113.10 -all"],
        },
        dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@diamond.example"],
      },
    });

    expect(diamond.status).toBe("pass");
    expect(diamond.findings).toEqual([]);
    expect(diamond.diff_vs_baseline).toBeNull();
    expect(await verifyReceiptHash(diamond)).toBe(true);

    // True cycle: loop.example -> b.example -> loop.example
    const trueCycle = await verifyEmailAuth({
      domain: "loop.example",
      snapshot: {
        spf: ["v=spf1 include:b.example -all"],
        spf_includes: {
          "b.example": ["v=spf1 include:loop.example -all"],
        },
        dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@loop.example"],
      },
    });

    expect(trueCycle.status).toBe("fail");
    expect(trueCycle.findings.map((f) => f.id)).toContain("SPF_INCLUDE_CYCLE:b.example->loop.example");
  });

  test("flags nested multiple SPF records and unresolved includes (never silent pass)", async () => {
    // 1. Nested include target with multiple v=spf1 records -> SPF_NESTED_MULTIPLE_RECORDS
    const nestedMulti = await verifyEmailAuth({
      domain: "nested-dup.example",
      snapshot: {
        spf: ["v=spf1 include:broken.example -all"],
        spf_includes: {
          "broken.example": [
            "v=spf1 ip4:203.0.113.1 -all",
            "v=spf1 ip4:203.0.113.2 -all",
          ],
        },
        dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@nested-dup.example"],
      },
    });

    expect(nestedMulti.status).toBe("fail");
    expect(nestedMulti.findings.map((f) => f.id)).toContain(
      "SPF_NESTED_MULTIPLE_RECORDS:broken.example",
    );

    // 2. Unresolved include via live DoH NXDOMAIN -> error finding & status !== "pass"
    const nxdomainFetch = makeMockDohFetch({
      "nx.example": ["v=spf1 include:missing.example -all"],
      "_dmarc.nx.example": ["v=DMARC1; p=reject; rua=mailto:dmarc@nx.example"],
    });
    const nxReceipt = await verifyEmailAuth({ domain: "nx.example" }, { fetchImpl: nxdomainFetch });
    expect(nxReceipt.status).not.toBe("pass");
    expect(nxReceipt.status).toBe("fail");
    expect(nxReceipt.findings.map((f) => f.id)).toContain("SPF_INCLUDE_UNRESOLVED:missing.example");

    // 3. Unresolved include via DoH server 503 error -> throws OperationalFetchError (502, never billable receipt)
    const errorDohFetch: FetchLike = async (input) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
      const name = (url.searchParams.get("name") ?? "").toLowerCase();
      if (name === "flaky.example") {
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 16, data: '"v=spf1 include:err.example -all"' }] }),
          { status: 200, headers: { "Content-Type": "application/dns-json" } },
        );
      }
      if (name === "_dmarc.flaky.example") {
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=reject; rua=mailto:dmarc@flaky.example"' }] }),
          { status: 200, headers: { "Content-Type": "application/dns-json" } },
        );
      }
      return new Response("upstream dns error", { status: 503 });
    };
    try {
      await verifyEmailAuth({ domain: "flaky.example" }, { fetchImpl: errorDohFetch });
      expect.unreachable("Expected OperationalFetchError on DoH 503");
    } catch (error) {
      expect(error).toBeInstanceOf(OperationalFetchError);
      expect((error as OperationalFetchError).statusCode).toBe(502);
    }

    // 4. Unresolved include omitted from offline snapshot.spf_includes -> status === "partial" (never silent pass)
    const partialOffline = await verifyEmailAuth({
      domain: "offline-missing.example",
      snapshot: {
        spf: ["v=spf1 include:omitted.example -all"],
        dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@offline-missing.example"],
      },
    });
    expect(partialOffline.status).toBe("partial");
    expect(partialOffline.not_tested.some((n) => n.item === "Unresolved nested SPF includes")).toBe(true);
  });

  test("rejects equivalent offline SPF include keys regardless of property order", async () => {
    const records = ["v=spf1 ip4:203.0.113.10 -all"];
    const duplicates: Record<string, string[]>[] = [
      { "SPF.EXAMPLE.": records, "spf.example": [] },
      { "spf.example": [], "SPF.EXAMPLE.": records },
      { "SPF.EXAMPLE": records, "spf.example": [] },
      { "spf.example.": records, "spf.example": [] },
    ];
    let requests = 0;
    const fetchImpl: FetchLike = async () => {
      requests++;
      throw new Error("Offline snapshots must not fetch");
    };
    const snapshot = {
      spf: ["v=spf1 include:SPF.Example. -all"],
      dmarc: ["v=DMARC1; p=reject; rua=mailto:dmarc@snapshot.example"],
    };
    const run = (spf_includes: Record<string, string[]>) => verifyEmailAuth({
      domain: "snapshot.example",
      timestamp_utc: "2026-01-01T00:00:00.000Z",
      snapshot: { ...snapshot, spf_includes },
    }, { fetchImpl });

    for (const duplicate of duplicates) {
      await expect(run(duplicate)).rejects.toThrow("snapshot.spf_includes contains duplicate normalized domain keys");
    }
    const uniqueMaps: Record<string, string[]>[] = [
      { "SPF.EXAMPLE.": records },
      { "spf.example": records },
      { "SPF.EXAMPLE.": records, "_other.example": [] },
    ];
    for (const unique of uniqueMaps) {
      const receipt = await run(unique);
      expect(receipt.status).toBe("pass");
      expect(receipt.findings).toEqual([]);
      expect(await verifyReceiptHash(receipt)).toBe(true);
    }
    expect(requests).toBe(0);
  });
});
