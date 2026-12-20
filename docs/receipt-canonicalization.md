# Receipt hash canonicalization

ProofGate hashes canonical UTF-8 JSON, not the original file bytes. For a complete receipt, discard only the top-level `receipt_sha256` field before canonicalizing. A matching hash checks the payload against its accompanying digest; it does not authenticate the issuer or establish that the claims are true or current.

For ordinary parsed JSON, the implementation sorts object keys recursively by JavaScript string order (UTF-16 code units), preserves array order, and emits compact JSON with JavaScript string escaping and number serialization. It encodes that text as UTF-8 before taking SHA-256. Do not assume a serializer that merely sorts keys produces the same bytes.

## Known-answer fragment

This small fragment is not a complete receipt. The input below intentionally has unsorted keys:

```json
{"summary":"Café 🌱","status":"pass"}
```

Its canonical text, with no trailing newline, is:

```json
{"status":"pass","summary":"Café 🌱"}
```

The SHA-256 of those UTF-8 bytes is `cc39bb2df942126800baed4f03f428a34d069ee45d608fec7341cccb9a6ce21f`. The ASCII-escaped representation below parses to the same value but is not canonical:

```json
{"status":"pass","summary":"Caf\u00e9 \ud83c\udf31"}
```

Hashing those escaped bytes directly gives `6b4b76124e5f3ee9cbe5fe7ce5bb86a1795a680c8105498d24b09c1797e7c0e2`. Parse and canonicalize first. The Unicode example does not establish compatibility for arbitrary string escaping, key ordering, or numbers in another language.

See the [implementation](../packages/core/src/receipt.ts) and the [offline test vectors](../test/receipt-canonicalization.test.ts).
