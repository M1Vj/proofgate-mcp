# ProofGate MCP

**[Match a quote to its source for free](https://m1vj.github.io/agentic-proof-web/tools/#proofgate)** or [get a receipt in VeriWeb](https://m1vj.github.io/agentic-proof-web/#workbench). For hosted automation, paste the JSON into [ProofGate on Apify](https://apify.com/m1vj/proofgate-mcp). Apify lists $0.005 per grounding check. Confirm the price before starting.

[![Glama MCP Server](https://glama.ai/mcp/servers/M1Vj/proofgate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/M1Vj/proofgate-mcp)
[![Glama MCP Connector](https://glama.ai/mcp/connectors/io.github.M1Vj/proofgate-mcp/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.M1Vj/proofgate-mcp)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-m1vj-proofgate-mcp-fc9ca008/badge.svg)](https://www.tensorblock.co/mcp/servers/github-m1vj-proofgate-mcp-fc9ca008)

Deterministic live and offline preflight verification server, REST API, [Apify Standby Pay-Per-Event Actor](https://apify.com/m1vj/proofgate-mcp), and MIT CLI. Every verification run emits a SHA-256 hashed `proofgate_receipt_v1` JSON receipt with explicit `not_tested[]` boundaries and baseline diffing (`new`, `open`, `resolved`).

Zero LLM calls. Zero Python runtime dependencies. `packages/core` uses Web-standard `fetch` and `crypto.subtle` only, running identically across Cloudflare Workers, Bun, Node 20+, and Docker.

## Try ProofGate MCP Online (Glama & Hosted Endpoints)

- **Glama MCP Server Listing:** [glama.ai/mcp/servers/M1Vj/proofgate-mcp](https://glama.ai/mcp/servers/M1Vj/proofgate-mcp) — browse all 5 tools, inspect the quality and security score, or test the server online using [MCP Inspector](https://glama.ai/mcp/inspector) before installing.
- **Hosted Apify Standby PPE Actor:** [apify.com/m1vj/proofgate-mcp](https://apify.com/m1vj/proofgate-mcp) — pay-per-event hosted execution (`$0.005–$0.020`/event) with zero billing on invalid inputs, SSRF blocks, or upstream transport outages.
- **Hosted Streamable HTTP Endpoint:** `https://proofgate-mcp.bjmabansag22.workers.dev/mcp` (`GET /.well-known/mcp.json` for discovery).

## Receipt Format (`proofgate_receipt_v1`)

Every tool returns a canonical receipt whose `receipt_sha256` is the SHA-256 hex digest of the directly serialized, lexicographically key-sorted JSON payload (excluding `receipt_sha256` itself):

```json
{
  "schema_version": "proofgate_receipt_v1",
  "tool": "verify_claim_grounding",
  "timestamp_utc": "2026-12-07T00:00:00.000Z",
  "target_hash": "<64-hex sha256>",
  "status": "pass",
  "summary": "All 2/2 claim quotes verified verbatim against supplied sources.",
  "findings": [],
  "diff_vs_baseline": {
    "new": [],
    "open": [],
    "resolved": ["FABRICATED_QUOTE:c1"]
  },
  "not_tested": [
    {
      "item": "Semantic entailment and paraphrasing",
      "reason": "Deterministic verbatim substring and offset verification only; semantic equivalence is not evaluated."
    }
  ],
  "receipt_sha256": "<64-hex sha256>"
}
```

Pass either `baseline_finding_ids: string[]` or a prior `baseline_receipt` object to populate `diff_vs_baseline` with `{ new, open, resolved }`. When no baseline is supplied, `diff_vs_baseline` is always emitted as `null` so the receipt JSON schema stays consistent.

### Check a saved receipt offline

Save the receipt object itself as `receipt.json` (not an API response wrapper). The example above is a template: its placeholder hashes will not match. From the repository root:

```sh
bun -e '
import { verifyReceiptHash } from "./packages/core/src/receipt.ts";
try {
  const receipt = await Bun.file("receipt.json").json();
  if (receipt?.schema_version !== "proofgate_receipt_v1") {
    throw new Error("unexpected receipt version");
  }
  const matches = await verifyReceiptHash(receipt);
  console.log(matches ? "Receipt hash matches" : "Receipt hash mismatch");
  process.exitCode = matches ? 0 : 1;
} catch {
  console.error("Could not read a proofgate_receipt_v1 JSON receipt");
  process.exitCode = 2;
}
'
```

This checks the saved JSON against its included digest without calling a tool or accessing the network. A match does not authenticate the issuer, validate the claims, or make the evidence current.

## Tools and Pricing

| Tool | Apify PPE Event | Unit Price (USD) | Free Demo Cap (Worker) | Hard Bounds |
|---|---|---:|---|---|
| `verify_claim_grounding` | `grounding-check` | `$0.005` | `<= 5` claims and `<= 20,000` source chars | Exact or whitespace-normalized verbatim quote + UTF-16 start-offset check |
| `verify_email_auth` | `email-auth-check` | `$0.005` | Offline `snapshot` mode (`<= 2` DKIM selectors) | SPF `<= 10` RFC 7208 DNS lookups + cycle guard, DMARC, explicit DKIM selectors |
| `verify_web_release` | `web-release-check` | `$0.010` | Paid when gate active | HTTP status, `noindex`, canonical, HSTS/CSP/XCTO, `robots.txt`/`llms.txt`, `form_contract` |
| `verify_hreflang_live` | `hreflang-cluster` | `$0.020` | Paid when gate active | `<= 25` unique normalized URLs or HTML fixtures, BCP-47, self-ref, reciprocal links, conflicts, `x-default`, response header binding |
| `verify_merchant_feed` | `merchant-feed-check` | `$0.020` | Paid when gate active | `<= 5,000` TSV rows, required columns, unique IDs, price, availability, HTTPS links, `<= 10` HEAD checks |

For `verify_claim_grounding`, `expected_offset` is a zero-based UTF-16 **start** index into the original `source.text`, not a byte or Unicode code-point count. `normalize_whitespace: true` changes how a match is found, not the offset’s coordinate system. For example, in `"🚀\r\nA\t B"`, the normalized quote `"A B"` starts at offset `4`: the rocket and CRLF each occupy two UTF-16 code units. Calculate offsets from the original source, not a normalized copy.

## Security, Error Boundaries, and DNS Pinning

All live fetches pass through `packages/core/src/ssrf.ts` plus the runtime-specific DNS adapter:

- **URL and IP guard**: Schemes are restricted strictly to `http:` and `https:`; URL credentials, `localhost`, `*.local`, `*.internal`, `*.localhost`, `*.home.arpa`, single-label hosts, private/loopback/link-local/CGNAT/metadata IPv4 (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `0.0.0.0/8`), IPv6 loopback/ULA/link-local/IPv4-mapped (`::1`, `fc00::/7`, `fe80::/10`, `::ffff:127.0.0.1`), and octal/hex/integer IP obfuscations are rejected with HTTP `403` (`SsrfBlockedError`).
- **Connection-bound TCP/TLS IP pinning on CLI and Apify Actor (`apps/cli/src/guardedFetch.ts`)**: Resolves all A and AAAA records via `node:dns/promises` (`{ all: true, verbatim: true }`) within the remaining timeout budget, fails closed if zero records or any resolved IP is private/reserved, and opens TCP/TLS sockets directly to the validated IP while preserving the original `Host` header and HTTPS TLS SNI `servername`, with manual redirect handling (zero automatic redirects).
- **Pre-flight DoH and runtime egress isolation on Cloudflare Workers (`apps/worker/src/index.ts`)**: Runs a default Cloudflare DNS-over-HTTPS (`https://cloudflare-dns.com/dns-query`, `Accept: application/dns-json`) A and AAAA precheck within the remaining request deadline (failing closed with `OperationalFetchError` if DoH fails, or `SsrfBlockedError` 403 if any resolved IP is private/reserved) alongside Cloudflare Workers' runtime egress isolation.
- **Bounded deadlines and stream caps**: Every fetch enforces a single absolute `timeoutMs` deadline across DNS resolution, connection setup, redirect hops (`maxRedirects: 3`), and byte-by-byte streaming (`maxBytes: 2097152`), with best-effort non-blocking stream cancellation on oversize, timeout, or error.
- **Zero billing on invalid inputs, SSRF blocks, or operational outages**:
  - `InvalidInputError` (`400`): Pre-execution schema validation rejects missing required fields, bad types, or duplicate normalized hreflang URLs before executing or billing.
  - `SsrfBlockedError` (`403`): Blocked targets and redirects never trigger x402 `/settle` or Apify `Actor.charge`.
  - `OperationalFetchError` (`502` / `504`): Network failures, timeouts, DoH transport errors, and 5xx upstream errors fail unbilled instead of being swallowed into billable receipts. Legitimate target defects (such as `404` on `/robots.txt` or `/llms.txt`, missing SPF/DMARC DNS records, or broken hreflang return links) still emit normal `proofgate_receipt_v1` receipts.

## Quick Start

### Install and Test

For the same toolchain used by CI and Docker, use Bun `1.3.7`.

```bash
bun install --frozen-lockfile
bun run typecheck
bun test
```

### CLI

Supply exactly one input with `--input` or `--json`. Each takes a single value and may appear only once. To compare runs, use one `--baseline` file from the same verifier or embed `baseline_finding_ids` or `baseline_receipt` in the input. Combining a file baseline with either embedded field exits with code `2`, even when the ID list is empty.

```bash
# Run an offline claim grounding verification
bun apps/cli/src/cli.ts verify claim-grounding \
  --json '{"sources":[{"id":"s1","text":"The median latency is 42ms."}],"claims":[{"claim_id":"c1","source_id":"s1","verbatim_quote":"42ms","expected_offset":22}]}' \
  --pretty

```

From the checkout root, compare two offline runs of the same verifier in Bash. The first command writes its output to a temporary receipt. The second command intentionally exits `1` and prints a receipt with `FABRICATED_QUOTE:c1` in `diff_vs_baseline.new`.

```bash
(
  baseline=$(mktemp) || exit
  trap 'rm -f -- "$baseline"' EXIT
  bun apps/cli/src/cli.ts verify claim-grounding \
    --json '{"sources":[{"id":"s1","text":"The median latency is 42ms."}],"claims":[{"claim_id":"c1","source_id":"s1","verbatim_quote":"42ms"}]}' \
    --pretty > "$baseline" || exit
  bun apps/cli/src/cli.ts verify claim-grounding \
    --json '{"sources":[{"id":"s1","text":"The median latency is 42ms."}],"claims":[{"claim_id":"c1","source_id":"s1","verbatim_quote":"43ms"}]}' \
    --baseline "$baseline" --pretty
)
```

```bash
# Run as a stdio MCP server (JSON-RPC 2.0 single requests, notifications, and batch arrays)
bun apps/cli/src/cli.ts mcp-stdio
```

Exit codes: `0` on `pass`, `1` on `fail` or `partial`, `2` on input, usage, SSRF, or operational fetch error.

### Cloudflare Worker (`apps/worker`)

Routes:
- `GET /` and `GET /health`: service status and pricing catalog
- `GET /.well-known/mcp.json`: MCP discovery manifest
- `GET /openapi.json`: OpenAPI 3.0.2 document with the request schema for each `POST /v1/:tool` route. Find its URL in the discovery manifest at `endpoints.openapi`.
- `POST /mcp`: Streamable HTTP MCP `2025-03-26` JSON-RPC 2.0 server (`initialize`, `ping`, and `tools/list` are always free). An accepted standalone notification or notification-only batch returns `202 Accepted` with an empty body. An accepted mixed request/notification batch returns `200 OK` with replies only for its requests.
- `GET /mcp`: returns `405 Method Not Allowed` with `Allow: POST`
- `POST /v1/:tool`: direct REST endpoint

x402 v2 payment gate environment variables:
- `PROOFGATE_PAYMENT_MODE`: `disabled | api_key | x402 | hybrid` (unrecognized values fail closed as `hybrid`)
- `PROOFGATE_API_KEYS_SHA256`: comma-separated SHA-256 hex digests of valid Bearer keys
- `PROOFGATE_X402_PAY_TO`: payment recipient address
- `PROOFGATE_X402_NETWORK`: CAIP-2 network (default `eip155:8453`)
- `PROOFGATE_X402_ASSET`: ERC-20 asset contract address (default Base USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
- `PROOFGATE_X402_FACILITATOR_URL`: x402 v2 facilitator base URL

For REST requests outside the free demo bounds, `api_key` mode returns `401 Unauthorized` with a `WWW-Authenticate: Bearer` challenge if the API key is missing or invalid. This is not an x402 payment challenge: it does not include `PAYMENT-REQUIRED`.

x402 v2 protocol flow:
1. Unpaid requests receive HTTP `402 Payment Required` with a base64-encoded `PAYMENT-REQUIRED` header and matching JSON body (`{ x402Version: 2, error, resource: { url, description, mimeType }, accepts: [{ scheme: "exact", network, amount, asset, payTo, maxTimeoutSeconds, extra: { name: "USD Coin", version: "2" } }], extensions: {} }`).
2. Clients retry with a base64-encoded `PAYMENT-SIGNATURE` header containing a `PaymentPayload` (`x402Version: 2`, non-null `payload` object, and `accepted` matching the server's `paymentRequirements`). Malformed or mismatched headers are rejected with `402` before contacting the facilitator.
3. The Worker posts `{ x402Version: 2, paymentPayload, paymentRequirements }` to `${PROOFGATE_X402_FACILITATOR_URL}/verify` and requires `isValid === true` before executing the tool.
4. Only after the tool succeeds without `InvalidInputError`, `SsrfBlockedError`, or `OperationalFetchError`, the Worker posts `{ x402Version: 2, paymentPayload, paymentRequirements }` to `${PROOFGATE_X402_FACILITATOR_URL}/settle`, requires `success === true` and a non-empty `transaction` string, and returns the base64-encoded `SettleResponse` JSON in the `PAYMENT-RESPONSE` header. Any facilitator failure fails closed with `402`.

### Apify Standby Actor (`apps/apify-actor`)

Configured with `usesStandbyMode: true` in `apps/apify-actor/.actor/actor.json`, pinned `apify@3.8.0` in `package.json` / `bun.lock` (installed via `bun install --frozen-lockfile --production` in `apps/apify-actor/Dockerfile`), and exact event prices in `apps/apify-actor/.actor/pay_per_event.json`.

- Mode detection checks `PROOFGATE_ACTOR_MODE` (`standby` or `single-run`) first, then `APIFY_META_ORIGIN === "STANDBY"` whenever `APIFY_META_ORIGIN` is set (so Apify Console/API single runs stay in single-run mode even with `ACTOR_WEB_SERVER_PORT` in the container image), falling back to `ACTOR_STANDBY_PORT` or `ACTOR_WEB_SERVER_PORT`. Port priority: `ACTOR_WEB_SERVER_PORT || ACTOR_STANDBY_PORT || APIFY_CONTAINER_PORT || 4321`.
- Validates `typeof Actor.charge === "function"` at startup and charges `Actor.charge({ eventName, count: 1 })` only after tool completion, failing closed with `402` if the charge result is missing, `chargedCount` is missing/non-finite, or `chargedCount < count` (reporting `APIFY_CHARGE_LIMIT_REACHED` when undercharged at the spending limit, while delivering the paid receipt on the final budget unit when `chargedCount >= count`).
- Single-run failures invoke `Actor.fail(err.message)` without calling `Actor.exit()`; `Actor.exit()` is called only on success. Invalid inputs, SSRF blocks, and operational fetch errors trigger zero charges.
- Local offline dev no-op charging requires `PROOFGATE_APIFY_OFFLINE_DEV=1` outside Apify runtime environments.

### Official MCP Registry, Container, and Live Endpoints

Published as `io.github.M1Vj/proofgate-mcp` (`v1.0.2`) via `server.json`, OCI image `ghcr.io/m1vj/proofgate-mcp:1.0.2` (built from root `Dockerfile` with `io.modelcontextprotocol.server.name` ownership annotation), Cloudflare Workers (`https://proofgate-mcp.bjmabansag22.workers.dev/mcp`), and Apify Store (`m1vj/proofgate-mcp`):

```bash
docker run --rm -i ghcr.io/m1vj/proofgate-mcp:1.0.2
```

## Repository Layout

- `packages/core/`: Pure Web-standard TypeScript verifier engine, SSRF guard, direct canonical JSON receipts, pre-execution schema validation, and shared MCP JSON-RPC 2.0 handler
- `apps/worker/`: Cloudflare Worker HTTP/MCP adapter, default Cloudflare DoH resolver, and fail-closed x402 v2 / API-key payment gate
- `apps/apify-actor/`: Apify Standby and single-run Pay-Per-Event Actor wrapper and locked Dockerfile
- `apps/cli/`: Connection-bound `guardedFetch` adapter, executable CLI, and stdio MCP bridge
- `test/`: Unit, integration, SSRF, x402 v2, Apify PPE, MCP 2025-03-26, and CLI test suites

## License

MIT. Copyright (c) 2026 Vj Mabansag.
