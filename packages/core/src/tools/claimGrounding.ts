import { buildReceipt } from "../receipt.ts";
import { effectiveClaimKey, validateClaimGroundingInput } from "../validation.ts";
import {
  type NotTestedItem,
  type ProofGateFinding,
  type ProofGateReceiptV1,
  type VerifyClaimGroundingInput,
} from "../types.ts";

interface NormalizedText {
  text: string;
  /** Maps each character index in `text` back to its starting index in the original string. */
  indexMap: number[];
}

function normalizeWithOffsetMap(raw: string): NormalizedText {
  let out = "";
  const indexMap: number[] = [];
  let inWhitespace = true; // trims leading whitespace

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (/\s/.test(ch)) {
      if (!inWhitespace) {
        out += " ";
        indexMap.push(i);
        inWhitespace = true;
      }
    } else {
      out += ch;
      indexMap.push(i);
      inWhitespace = false;
    }
  }

  if (out.endsWith(" ")) {
    out = out.slice(0, -1);
    indexMap.pop();
  }

  return { text: out, indexMap };
}

function findAllNormalizedStartOffsets(source: NormalizedText, normalizedQuote: string): number[] {
  if (!normalizedQuote) return [];
  const offsets: number[] = [];
  let searchFrom = 0;
  while (searchFrom <= source.text.length - normalizedQuote.length) {
    const idx = source.text.indexOf(normalizedQuote, searchFrom);
    if (idx === -1) break;
    const origOffset = source.indexMap[idx];
    if (origOffset !== undefined) {
      offsets.push(origOffset);
    }
    searchFrom = idx + 1;
  }
  return offsets;
}

const NOT_TESTED: NotTestedItem[] = [
  {
    item: "Semantic entailment and paraphrasing",
    reason: "Deterministic verbatim substring and offset verification only; semantic equivalence is not evaluated.",
  },
  {
    item: "External source authenticity",
    reason: "Quotes are verified solely against caller-supplied source text, not fetched from external primary documents.",
  },
  {
    item: "Factual truth of source documents",
    reason: "Source texts are treated as authoritative inputs without independent fact-checking.",
  },
];

function unknownSourceFindingId(claimKey: string, sourceId: string): string {
  if (!claimKey.includes(":") && !sourceId.includes(":")) {
    return `UNKNOWN_SOURCE_ID:${claimKey}:${sourceId}`;
  }

  // Every legacy ID has another colon after the family. The encoded JSON
  // tuple cannot contain a raw colon, so it cannot collide with a legacy ID.
  const tuple = encodeURIComponent(JSON.stringify([claimKey, sourceId]));
  return `UNKNOWN_SOURCE_ID:v2.${tuple}`;
}

function ambiguousOffsetAdvice(claimKey: string, expected: number, first: number) {
  return {
    message: `Quote for claim '${claimKey}' has multiple matches, none at expected_offset ${expected}. The first match at offset ${first} is one example.`,
    remediation: "Inspect the intended occurrence and set expected_offset to its UTF-16 start index in the original source.",
  };
}

export async function verifyClaimGrounding(
  input: VerifyClaimGroundingInput,
): Promise<ProofGateReceiptV1> {
  validateClaimGroundingInput(input);

  const normalizeWhitespace = input.normalize_whitespace === true;
  const sourceMap = new Map<string, string>();
  const normalizedSourceCache = new Map<string, NormalizedText>();

  for (let i = 0; i < input.sources.length; i++) {
    const src = input.sources[i]!;
    sourceMap.set(src.id, src.text);
  }

  const findings: ProofGateFinding[] = [];
  let verifiedCount = 0;

  for (let i = 0; i < input.claims.length; i++) {
    const claim = input.claims[i]!;
    const claimKey = effectiveClaimKey(claim.claim_id, i);
    const locator = `claim:${claimKey}`;

    if (claim.verbatim_quote.trim().length === 0) {
      findings.push({
        id: `EMPTY_QUOTE:${claimKey}`,
        severity: "error",
        locator,
        message: `Claim '${claimKey}' supplied an empty or whitespace-only verbatim_quote.`,
        remediation: "Provide a non-empty verbatim quote copied directly from the referenced source.",
      });
      continue;
    }

    if (!sourceMap.has(claim.source_id)) {
      findings.push({
        id: unknownSourceFindingId(claimKey, claim.source_id),
        severity: "error",
        locator,
        message: `Claim '${claimKey}' references unknown source_id '${claim.source_id}'.`,
        remediation: "Ensure claim.source_id matches an id present in the supplied sources array.",
      });
      continue;
    }

    const sourceText = sourceMap.get(claim.source_id)!;
    const expectedOffset = claim.expected_offset;

    if (!normalizeWhitespace) {
      const firstIndex = sourceText.indexOf(claim.verbatim_quote);
      if (firstIndex === -1) {
        findings.push({
          id: `FABRICATED_QUOTE:${claimKey}`,
          severity: "error",
          locator,
          message: `Verbatim quote for claim '${claimKey}' was not found in source '${claim.source_id}'.`,
          remediation: "Replace the quote with an exact substring from the source text or enable normalize_whitespace if only spacing differs.",
        });
        continue;
      }

      if (expectedOffset !== undefined) {
        const matchesAtExpected =
          sourceText.slice(expectedOffset, expectedOffset + claim.verbatim_quote.length) ===
          claim.verbatim_quote;
        if (!matchesAtExpected) {
          // Advance by one code unit so overlapping occurrences count.
          const repeated = sourceText.indexOf(claim.verbatim_quote, firstIndex + 1) !== -1;
          findings.push({
            id: `OFFSET_MISMATCH:${claimKey}`,
            severity: "error",
            locator,
            ...(repeated ? ambiguousOffsetAdvice(claimKey, expectedOffset, firstIndex) : {
              message: `Quote for claim '${claimKey}' was not found at expected_offset ${expectedOffset} (first exact match at offset ${firstIndex}).`,
              remediation: `Update expected_offset to ${firstIndex} or verify the locator against source '${claim.source_id}'.`,
            }),
          });
          continue;
        }
      }

      verifiedCount++;
    } else {
      let normalizedSource = normalizedSourceCache.get(claim.source_id);
      if (!normalizedSource) {
        normalizedSource = normalizeWithOffsetMap(sourceText);
        normalizedSourceCache.set(claim.source_id, normalizedSource);
      }
      const normalizedQuote = normalizeWithOffsetMap(claim.verbatim_quote).text;
      const matchOffsets = findAllNormalizedStartOffsets(normalizedSource, normalizedQuote);

      if (matchOffsets.length === 0) {
        findings.push({
          id: `FABRICATED_QUOTE:${claimKey}`,
          severity: "error",
          locator,
          message: `Whitespace-normalized quote for claim '${claimKey}' was not found in source '${claim.source_id}'.`,
          remediation: "Replace the quote with text that actually appears in the referenced source.",
        });
        continue;
      }

      if (expectedOffset !== undefined && !matchOffsets.includes(expectedOffset)) {
        findings.push({
          id: `OFFSET_MISMATCH:${claimKey}`,
          severity: "error",
          locator,
          ...(matchOffsets.length > 1 ? ambiguousOffsetAdvice(claimKey, expectedOffset, matchOffsets[0]!) : {
            message: `Normalized quote for claim '${claimKey}' did not start at expected_offset ${expectedOffset} (matched at offset ${matchOffsets[0]}).`,
            remediation: `Update expected_offset to ${matchOffsets[0]} to match the source start position.`,
          }),
        });
        continue;
      }

      verifiedCount++;
    }
  }

  const totalClaims = input.claims.length;
  const matchMode = normalizeWhitespace ? "with whitespace normalization" : "verbatim";
  const summary =
    findings.length === 0
      ? `All ${verifiedCount}/${totalClaims} claim quotes verified ${matchMode} against supplied sources.`
      : `${verifiedCount}/${totalClaims} claims verified; ${findings.length} grounding finding(s) detected.`;

  return buildReceipt({
    tool: "verify_claim_grounding",
    target: {
      normalize_whitespace: normalizeWhitespace,
      sources: input.sources.map((s) => ({ id: s.id, length: s.text.length, text: s.text })),
      claims: input.claims,
    },
    summary,
    findings,
    notTested: normalizeWhitespace
      ? [
          {
            ...NOT_TESTED[0]!,
            reason: "Only quote text and source offsets are checked with whitespace normalization; semantic equivalence is not evaluated.",
          },
          ...NOT_TESTED.slice(1),
        ]
      : NOT_TESTED,
    baselineInput: input,
  });
}
