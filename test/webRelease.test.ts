import { describe, expect, test } from "bun:test";
import {
  OperationalFetchError,
  SsrfBlockedError,
  verifyReceiptHash,
  verifyWebRelease,
  type FetchLike,
} from "../packages/core/src/index.ts";

const HEALTHY_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>ProofGate Launch</title>
  <link rel="canonical" href="https://launch.example/contact" />
</head>
<body>
  <form id="contact-form" action="/api/contact" method="POST">
    <input name="email" type="email" required />
    <textarea name="message" required></textarea>
    <button type="submit">Send</button>
  </form>
</body>
</html>`;

const HEALTHY_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Content-Security-Policy": "default-src 'self'",
  "X-Content-Type-Options": "nosniff",
};

describe("verify_web_release", () => {
  test("tracks wildcard membership across robots.txt groups and line endings", async () => {
    for (const [content, blocked] of [
      ["User-agent: *\rDisallow: /", true],
      ["User-agent: *\nUser-agent: ExampleBot\nDisallow: /", true],
      ["User-agent: ExampleBot\r\nUser-agent: *\r\nDisallow: /", true],
      ["User-agent: * # group\n\n# comment\nSitemap: https://site.example/map\nUser-agent: Bot\nDisallow: /", true],
      ["User-agent: *\nDisallow: /\nAllow: /public", true],
      ["User-agent: *\nDisallow: /\nUser-agent: Bot\nAllow: /", true],
      ["User-agent: *\nAllow: /public\nUser-agent: Bot\nDisallow: /", false],
      ["User-agent: *\nDisallow:\nUser-agent: Bot\nDisallow: /", false],
      ["User-agent: *\nDisallow: /\nUser-agent: *\nAllow: /", false],
      ["User-agent: *\nUser-agent: Bot\nAllow: /\nDisallow: /", false],
    ] as const) {
      const receipt = await verifyWebRelease({
        html: HEALTHY_HTML, headers: HEALTHY_HEADERS,
        check_robots_txt: true, robots_txt_content: content,
      });
      const finding = receipt.findings.find(({ id }) => id === "ROBOTS_TXT_DISALLOW_ALL");
      expect(Boolean(finding)).toBe(blocked);
      if (finding) {
        expect(finding).toMatchObject({ severity: "error", locator: "robots.txt" });
        expect(finding.message).toContain("Allow: /");
        expect(finding.message).not.toContain("blocking all crawlers");
      }
      expect(await verifyReceiptHash(receipt)).toBe(true);
    }
  });

  test("inline HTML only fetches enabled policy files whose content is missing", async () => {
    const fetched: string[] = [];
    const resolved: string[] = [];
    const robots = "User-agent: *\nAllow: /\n";
    const llms = "# Launch Docs\n";
    const options = {
      resolveHostIps: async (hostname: string) => {
        resolved.push(hostname);
        return ["93.184.216.34"];
      },
      fetchImpl: async (input: string | URL | Request) => {
        const url = new URL(input instanceof Request ? input.url : input);
        fetched.push(url.href);
        if (url.href === "https://launch.example/robots.txt") return new Response(robots);
        if (url.href === "https://launch.example/llms.txt") return new Response(llms);
        throw new Error("Unexpected page or network path in inline fixture");
      },
    };
    const base = {
      url: "https://launch.example/contact",
      html: HEALTHY_HTML,
      headers: HEALTHY_HEADERS,
      check_robots_txt: true,
      check_llms_txt: true,
    };

    const offline = await verifyWebRelease({
      ...base, robots_txt_content: robots, llms_txt_content: llms,
    }, options);
    expect(offline.status).toBe("pass");
    expect(fetched.splice(0)).toEqual([]);
    expect(resolved.splice(0)).toEqual([]);

    const withoutUrl = await verifyWebRelease({
      html: HEALTHY_HTML, headers: HEALTHY_HEADERS,
      check_robots_txt: true, check_llms_txt: true,
    }, options);
    expect(withoutUrl.status).toBe("pass");
    expect(withoutUrl.not_tested.map(({ item }) => item)).toEqual(
      expect.arrayContaining(["robots.txt check", "llms.txt check"]),
    );
    expect(fetched.splice(0)).toEqual([]);
    expect(resolved.splice(0)).toEqual([]);

    const robotsOnly = await verifyWebRelease({ ...base, llms_txt_content: llms }, options);
    expect(robotsOnly.status).toBe("pass");
    expect(fetched.splice(0)).toEqual(["https://launch.example/robots.txt"]);
    expect(resolved.splice(0)).toEqual(["launch.example"]);

    const llmsOnly = await verifyWebRelease({ ...base, robots_txt_content: robots }, options);
    expect(llmsOnly.status).toBe("pass");
    expect(fetched.splice(0)).toEqual(["https://launch.example/llms.txt"]);
    expect(resolved.splice(0)).toEqual(["launch.example"]);
  });

  test("Healthy -> Targeted Fault -> Restored with form contract, robots.txt, and llms.txt", async () => {
    const formContract = {
      form_id: "contact-form",
      action: "/api/contact",
      method: "POST",
      required_inputs: ["email", "message"],
    };

    // 1. Healthy
    const healthy = await verifyWebRelease({
      url: "https://launch.example/contact",
      html: HEALTHY_HTML,
      status_code: 200,
      headers: HEALTHY_HEADERS,
      expected_canonical: "https://launch.example/contact",
      check_robots_txt: true,
      robots_txt_content: "User-agent: *\nAllow: /\n",
      check_llms_txt: true,
      llms_txt_content: "# Launch Docs\nhttps://launch.example/docs\n",
      form_contract: formContract,
    });

    expect(healthy.status).toBe("pass");
    expect(healthy.findings).toEqual([]);
    expect(await verifyReceiptHash(healthy)).toBe(true);

    // 2. Targeted Fault (noindex meta + X-Robots-Tag + wrong canonical + missing form input + disallow-all robots.txt)
    const faultedHtml = `<!doctype html>
<html>
<head>
  <meta name="robots" content="noindex, nofollow" />
  <link rel="canonical" href="https://staging.example/contact" />
</head>
<body>
  <form id="contact-form" action="/api/old-contact" method="GET">
    <input name="email" type="email" />
  </form>
</body>
</html>`;

    const faulted = await verifyWebRelease({
      url: "https://launch.example/contact",
      html: faultedHtml,
      status_code: 200,
      headers: {
        ...HEALTHY_HEADERS,
        "X-Robots-Tag": "noindex",
      },
      expected_canonical: "https://launch.example/contact",
      check_robots_txt: true,
      robots_txt_content: "User-agent: *\nDisallow: /\n",
      check_llms_txt: true,
      llms_txt_content: "# Launch Docs\n",
      form_contract: formContract,
      baseline_receipt: healthy,
    });

    expect(faulted.status).toBe("fail");
    const faultIds = faulted.findings.map((f) => f.id);
    expect(faultIds).toContain("META_ROBOTS_NOINDEX");
    expect(faultIds).toContain("X_ROBOTS_NOINDEX");
    expect(faultIds).toContain("CANONICAL_MISMATCH");
    expect(faultIds).toContain("FORM_ACTION_MISMATCH");
    expect(faultIds).toContain("FORM_METHOD_MISMATCH");
    expect(faultIds).toContain("FORM_INPUT_MISSING:message");
    expect(faultIds).toContain("ROBOTS_TXT_DISALLOW_ALL");
    expect(faulted.diff_vs_baseline?.new).toEqual([...faultIds].sort());

    // 3. Restored
    const restored = await verifyWebRelease({
      url: "https://launch.example/contact",
      html: HEALTHY_HTML,
      status_code: 200,
      headers: HEALTHY_HEADERS,
      expected_canonical: "https://launch.example/contact",
      check_robots_txt: true,
      robots_txt_content: "User-agent: *\nAllow: /\n",
      check_llms_txt: true,
      llms_txt_content: "# Launch Docs\nhttps://launch.example/docs\n",
      form_contract: formContract,
      baseline_receipt: faulted,
    });

    expect(restored.status).toBe("pass");
    expect(restored.findings).toEqual([]);
    expect(restored.diff_vs_baseline).toEqual({
      new: [],
      open: [],
      resolved: [...faultIds].sort(),
    });
    expect(await verifyReceiptHash(restored)).toBe(true);
  });

  test("fetches live URL, robots.txt, and llms.txt via injectable safeFetch", async () => {
    const fetchImpl: FetchLike = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://site.example/page") {
        return new Response(HEALTHY_HTML.replace("https://launch.example/contact", "https://site.example/page"), {
          status: 200,
          headers: HEALTHY_HEADERS,
        });
      }
      if (url === "https://site.example/robots.txt") {
        return new Response("User-agent: *\nAllow: /\n", { status: 200 });
      }
      if (url === "https://site.example/llms.txt") {
        return new Response("Not Found", { status: 404 });
      }
      return new Response("Not Found", { status: 404 });
    };

    const receipt = await verifyWebRelease(
      {
        url: "https://site.example/page",
        expected_canonical: "https://site.example/page",
        check_robots_txt: true,
        check_llms_txt: true,
      },
      { fetchImpl },
    );

    expect(receipt.status).toBe("pass");
    expect(receipt.findings.map((f) => f.id)).toEqual(["LLMS_TXT_MISSING"]);
    expect(receipt.diff_vs_baseline).toBeNull();
    expect(await verifyReceiptHash(receipt)).toBe(true);
  });

  test("binds target_hash and receipt_sha256 to actual HTML content and headers even for same-length bodies at same timestamp", async () => {
    const fixedTs = "2026-12-07T00:00:00.000Z";
    const htmlA = `<html><head><link rel="canonical" href="https://same.example/" /></head><body>AAAA</body></html>`;
    const htmlB = `<html><head><link rel="canonical" href="https://same.example/" /></head><body>BBBB</body></html>`;
    expect(htmlA.length).toBe(htmlB.length);

    const receiptA = await verifyWebRelease({
      url: "https://same.example/",
      html: htmlA,
      status_code: 200,
      headers: HEALTHY_HEADERS,
      timestamp_utc: fixedTs,
    });
    const receiptB = await verifyWebRelease({
      url: "https://same.example/",
      html: htmlB,
      status_code: 200,
      headers: HEALTHY_HEADERS,
      timestamp_utc: fixedTs,
    });
    const receiptDiffHeaders = await verifyWebRelease({
      url: "https://same.example/",
      html: htmlA,
      status_code: 200,
      headers: { ...HEALTHY_HEADERS, "X-Release-Build": "v2" },
      timestamp_utc: fixedTs,
    });

    expect(receiptA.diff_vs_baseline).toBeNull();
    expect(receiptA.target_hash).not.toBe(receiptB.target_hash);
    expect(receiptA.receipt_sha256).not.toBe(receiptB.receipt_sha256);
    expect(receiptA.target_hash).not.toBe(receiptDiffHeaders.target_hash);
    expect(await verifyReceiptHash(receiptA)).toBe(true);
    expect(await verifyReceiptHash(receiptB)).toBe(true);
  });

  test("rethrows SsrfBlockedError (403) when robots.txt or llms.txt redirects to an internal host", async () => {
    const robotsSsrfFetch: FetchLike = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://site.example/page") {
        return new Response(HEALTHY_HTML, { status: 200, headers: HEALTHY_HEADERS });
      }
      if (url === "https://site.example/robots.txt") {
        return new Response(null, {
          status: 302,
          headers: { Location: "http://169.254.169.254/latest/meta-data/" },
        });
      }
      return new Response("ok", { status: 200 });
    };

    try {
      await verifyWebRelease(
        { url: "https://site.example/page", check_robots_txt: true },
        { fetchImpl: robotsSsrfFetch },
      );
      expect.unreachable("Expected SsrfBlockedError for robots.txt SSRF redirect");
    } catch (error) {
      expect(error).toBeInstanceOf(SsrfBlockedError);
      expect((error as SsrfBlockedError).statusCode).toBe(403);
    }

    const llmsSsrfFetch: FetchLike = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://site.example/page") {
        return new Response(HEALTHY_HTML, { status: 200, headers: HEALTHY_HEADERS });
      }
      if (url === "https://site.example/llms.txt") {
        return new Response(null, {
          status: 301,
          headers: { Location: "http://127.0.0.1:8080/internal" },
        });
      }
      return new Response("ok", { status: 200 });
    };

    try {
      await verifyWebRelease(
        { url: "https://site.example/page", check_llms_txt: true },
        { fetchImpl: llmsSsrfFetch },
      );
      expect.unreachable("Expected SsrfBlockedError for llms.txt SSRF redirect");
    } catch (error) {
      expect(error).toBeInstanceOf(SsrfBlockedError);
      expect((error as SsrfBlockedError).statusCode).toBe(403);
    }
  });

  test("throws OperationalFetchError (502) on upstream 5xx/transport errors while keeping 404 robots/llms as normal receipts", async () => {
    try {
      await verifyWebRelease(
        { url: "https://flaky.example/page" },
        { fetchImpl: async () => new Response("Service Unavailable", { status: 503 }) },
      );
      expect.unreachable("Expected OperationalFetchError for 503");
    } catch (error) {
      expect(error).toBeInstanceOf(OperationalFetchError);
      expect((error as OperationalFetchError).statusCode).toBe(502);
    }

    try {
      await verifyWebRelease(
        { url: "https://flaky.example/page", check_robots_txt: true },
        {
          fetchImpl: async (input) => {
            const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
            if (u === "https://flaky.example/page") {
              return new Response(HEALTHY_HTML, { status: 200, headers: HEALTHY_HEADERS });
            }
            throw new Error("ECONNRESET");
          },
        },
      );
      expect.unreachable("Expected OperationalFetchError for robots.txt transport error");
    } catch (error) {
      expect(error).toBeInstanceOf(OperationalFetchError);
      expect((error as OperationalFetchError).statusCode).toBe(502);
    }
  });
});
