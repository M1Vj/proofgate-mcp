# ProofGate MCP

ProofGate runs deterministic preflight checks and returns a JSON receipt you can store, diff and audit later. Each receipt carries a SHA-256 digest, a list of findings with remediation text, and a `not_tested` list that states what the check did not cover.

It is built for AI agents that cite sources, release pipelines that need a go/no-go gate, and teams that want evidence of what was checked and when. No LLM is involved. The same input produces the same findings.

## Tools

| Tool | What it checks | Bounds |
|---|---|---|
| `verify_claim_grounding` | Each claimed quote appears verbatim in the source text you supply, optionally at an exact character offset. `normalize_whitespace` tolerates spacing differences. | Offline. Sources are your input, nothing is fetched. |
| `verify_email_auth` | SPF (with RFC 7208 lookup counting and cycle detection), DMARC and the DKIM selectors you name. | Live DNS lookup, or offline from a `snapshot` of records. SPF stops at 10 DNS lookups. |
| `verify_web_release` | HTTP status, `noindex` directives, canonical link, HSTS, CSP and `X-Content-Type-Options`, optional `robots.txt` and `llms.txt`, and an optional form contract (form id, action, method, required inputs). | Live `url` or offline `html` plus `headers`. |
| `verify_hreflang_live` | BCP-47 language tags, self-references, reciprocal return links, conflicting targets and an `x-default` advisory across a cluster. | Up to 25 `urls`, or up to 25 offline `pages`. |
| `verify_merchant_feed` | Google Merchant TSV rows: required columns, duplicate IDs, price syntax, availability values and HTTPS links. | Up to 5,000 rows. Optional `sample_head_checks` sends up to 10 HEAD requests. |

Every tool also accepts `baseline_finding_ids` or a prior `baseline_receipt`. With either, the receipt adds `diff_vs_baseline` with `new`, `open` and `resolved` finding IDs. `timestamp_utc` pins the receipt timestamp for reproducible runs.

## Run it as an Actor

Pick a tool and pass its arguments. This input checks that a quote sits at offset 22 of a source:

```json
{
  "tool": "verify_claim_grounding",
  "arguments": {
    "sources": [{ "id": "s1", "text": "The median latency is 42ms." }],
    "claims": [
      { "claim_id": "c1", "source_id": "s1", "verbatim_quote": "42ms", "expected_offset": 22 }
    ]
  }
}
```

Start it from the Apify Console, or call it through the Apify API and read the receipt straight from the dataset:

```bash
curl -X POST "https://api.apify.com/v2/acts/m1vj~proofgate-mcp/run-sync-get-dataset-items" \
  -H "Authorization: Bearer <YOUR_APIFY_TOKEN>" \
  -H "Content-Type: application/json" \
  -d @input.json
```

Each run writes one receipt to the default dataset.

## Connect over MCP (Standby)

The Actor also runs in Apify Standby mode as a Streamable HTTP MCP server (protocol `2025-03-26`):

```
https://m1vj--proofgate-mcp.apify.actor/mcp
```

Add it to any MCP client that supports remote servers, passing your Apify token:

```json
{
  "mcpServers": {
    "proofgate": {
      "url": "https://m1vj--proofgate-mcp.apify.actor/mcp",
      "headers": { "Authorization": "Bearer <YOUR_APIFY_TOKEN>" }
    }
  }
}
```

Standby also exposes:

- `POST /v1/{tool}` with the tool arguments as the JSON body
- `GET /.well-known/mcp.json` for discovery, including every tool's input schema
- `GET /health`

`initialize`, `ping` and `tools/list` are free.

## Receipt

The input above returns:

```json
{
  "schema_version": "proofgate_receipt_v1",
  "tool": "verify_claim_grounding",
  "timestamp_utc": "2026-12-17T00:00:00.000Z",
  "target_hash": "<64-hex sha256>",
  "status": "pass",
  "summary": "All 1/1 claim quotes verified verbatim against supplied sources.",
  "findings": [],
  "diff_vs_baseline": null,
  "not_tested": [
    {
      "item": "Semantic entailment and paraphrasing",
      "reason": "Deterministic verbatim substring and offset verification only; semantic equivalence is not evaluated."
    },
    {
      "item": "External source authenticity",
      "reason": "Quotes are verified solely against caller-supplied source text, not fetched from external primary documents."
    },
    {
      "item": "Factual truth of source documents",
      "reason": "Source texts are treated as authoritative inputs without independent fact-checking."
    }
  ],
  "receipt_sha256": "<64-hex sha256>"
}
```

- `status` is `pass`, `fail` or `partial`.
- Each finding has `id`, `severity` (`error`, `warning`, `info`), `locator`, `message` and `remediation`. A wrong offset, for example, yields `OFFSET_MISMATCH:c1` with the offset where the quote was actually found.
- `receipt_sha256` is the SHA-256 of the receipt serialized as key-sorted JSON without that field. Recompute it to confirm the receipt was not edited. It is a digest, not a signature.

## Pricing

Pay-per-event. You pay once per completed receipt. There is no start fee.

| Tool | Event | Price (USD) |
|---|---|---:|
| `verify_claim_grounding` | `grounding-check` | $0.005 |
| `verify_email_auth` | `email-auth-check` | $0.005 |
| `verify_web_release` | `web-release-check` | $0.010 |
| `verify_hreflang_live` | `hreflang-cluster` | $0.020 |
| `verify_merchant_feed` | `merchant-feed-check` | $0.020 |

## Errors and billing

Invalid inputs and runtime failures are never charged. The event is charged only after a receipt is produced.

- Invalid input (missing fields, wrong types, more than 25 hreflang URLs, more than 5,000 feed rows) returns a `400` error before any work runs.
- A blocked target returns `403`. See the safety section below.
- Network failures, timeouts and upstream 5xx responses return `502` or `504`.
- A real defect on the target is a result, not an error. A missing DMARC record, a `404` on `robots.txt` or a broken return link produces a normal receipt with findings, and that receipt is charged.
- If Apify cannot confirm the charge, for instance because your spending limit is reached, the receipt is withheld and the call returns an error.

## Safety and privacy

- Only public `http` and `https` targets are fetched. Localhost, private, link-local, carrier-grade NAT and cloud metadata addresses are refused, including obfuscated IP forms. Hostnames are resolved first and the connection is pinned to the checked IP.
- Redirects are followed manually, at most 3 hops, each one re-checked.
- Responses are capped at 2 MiB, and one deadline covers DNS, connect, redirects and download.
- Every tool is read-only. Nothing is posted to your targets, and form contracts are checked by reading HTML, not by submitting forms.
- Offline modes (`snapshot`, `html`, `pages`, `tsv_content`, claim sources) make no network requests.

## FAQ

**Does it judge whether a claim is true?**
No. It checks that the quote exists in the source you gave it. Paraphrase, entailment and the truth of the source are listed under `not_tested`.

**Can I run checks without touching the live site?**
Yes. Pass HTML, headers, DNS snapshots or TSV content and nothing is fetched. The receipt format is the same.

**How do I track regressions between releases?**
Store the receipt, then pass it back as `baseline_receipt` on the next run. `diff_vs_baseline` lists findings that are new, still open or resolved.

**Why did my DKIM check report nothing?**
DKIM keys live under selector names that cannot be discovered from DNS. List them in `dkim_selectors`.
