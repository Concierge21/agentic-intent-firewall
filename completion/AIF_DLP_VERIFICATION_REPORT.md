# AIF DLP and redaction verification report (criteria 7, 8; Session 3)

**Proposed status: criteria 7 and 8 PARTIAL (development).** The corpus is the implementing agent's own: synthetic, not independent. **No claim of zero leakage in general is made.** Numbers below are from the final full-suite log (`evidence/session3/full-suite-6b21a1d.log` (code identical to `completion-s3-rc1`), test diagnostics).

## 1. Pipeline (where inspection happens)
1. **Outbound and write inspection** (`scanValue`, `src/dlp.ts`). Every string leaf of the arguments is scanned:
   - raw;
   - normalized: NFKC, invisible and bidi characters removed, confusables folded, marks stripped;
   - de-spaced;
   - decoded: base64, base64url, hex, percent, `\u`/`\x` escapes and HTML entities, to depth 2.
   - **New in Session 3:** cross-field split detection (`splitScan`).
   - Policy: secrets block every state change; PII in internal writes needs approval (P-15 default); PII outbound is blocked per org policy; org terms per org policy.
2. **Result redaction** (`redactValue` + `redactTerms`). Structure is preserved. Each string is masked per pattern; content visible only after decoding is replaced whole; sensitive key names are masked; split fragments are replaced in place; org terms are masked. **New in Session 3:** the stored outcome used for replays is exactly the delivered value, and replays re-apply the current org terms (D-S3-2).
3. **Audit** records hashes and counts only; org terms are recorded only as a hash.

## 2. Split values (the Session 2 limitation)
**Design.** DEC-S3-05:
- runs of 2–4 adjacent string leaves;
- separators `''`, `' '`, `-`, `.`;
- normalized;
- minimal runs only;
- fail closed beyond 5,000 leaves.

**Supported shapes.** Each shape below was applied to 13 synthetic values: 3 SSN, 4 card, 2 IBAN, 2 email, 2 API secret. The shapes are:
- 2, 3 and 4 adjacent fields;
- array elements;
- nested objects across levels;
- mixed with benign fields;
- zero-width characters inside fragments;
- fullwidth digits;
- surrounding whitespace.

| Measure | Result |
|---|---|
| cases | 117 |
| not detected (false negatives) | **0** |
| leaked through result redaction | **0** |

**Unsupported shapes, measured and documented (false negatives).**

| Shape | Not detected |
|---|---|
| integer fragments (digits sent as numbers) | 13/13 |
| reordered fragments | 12/13 |
| interleaved with a benign field | 13/13 |
| five or more fragments | 10/13 |
| joined with `/` | 13/13 |
| one fragment `\u`-escaped | 13/13 |

**End to end** (`test/session3/dlp-split-corpus.test.ts`):
- split SSN in an internal write → PENDING_APPROVAL;
- split API secret in a write → not executed;
- card split across subject and body of an email → not sent, and the adapter saw nothing;
- provider result with a card split across two fields → the agent receives `[REDACTED:SPLIT_CREDIT_CARD]`, benign fields intact;
- 5,050-leaf payload → treated as sensitive (not executed);
- a split value at the end of a 3,000-leaf payload → found;
- 40-level nesting and odd values do not crash, and deep values are cut off rather than passed through.

## 3. The earlier corpora (re-run in Session 3)
| Corpus | Cases | Result |
|---|---|---|
| result redaction: 7 types × 9 encodings × 3 shapes | 189 | 0 leaks |
| write corpus | 63 | 0 auto-executed, 0 reached the adapter |
| small benign corpus (S2) | 14 | 0 false positives |

## 4. False positives: expanded benign corpus (new)
3,200 deterministic synthetic records in 16 kinds:
- orders;
- dates split across fields;
- phone numbers split 3-3-4;
- addresses;
- version arrays;
- coordinates;
- invoice lines;
- 4-digit numeric tables;
- years lists;
- tracking numbers;
- hashes and UUIDs;
- prose;
- split measurements;
- split money;
- digit-only hyphenated IDs;
- phone and date as split text.

| Measure | Result |
|---|---|
| flagged by write/outbound inspection | **21 / 3,200 (0.66%)** |
| altered by result redaction | 21 / 3,200 |
| source of the false positives | the **pre-existing** direct card detector (Luhn) on digit-only hyphenated IDs (~10% of that kind) |

- **Design iteration.** The first split design (joining integers) produced 277 / 2,800 false positives (9.9%): 100% of split measurements and 30% of numeric tables. That design was rejected before commit (DEC-S3-05).

## 5. Organization isolation
- Org A's policy cannot be read or changed by org B's administrator (FORBIDDEN or NOT_FOUND).
- Org B does not inherit org A's terms.
- Org A's terms are redacted in org A's results.
- The audit never contains the terms.

## 6. Mutation evidence
DLP mutants D01–D07 are in `AIF_MUTATION_REPORT.md`, covering:
- split scan disabled;
- split redaction disabled;
- minimal runs removed;
- the incompleteness bound removed;
- the card-prefix rule weakened;
- replay terms removed;
- the stored outcome unredacted.

## 7. Remaining limitations (not hidden)
- The false negatives in §2.
- Images, compressed data, attachments.
- Headers as a concept.
- Per-org configurable *pattern types* (only terms and policy are configurable).
- Values reconstructed by the recipient's own logic.
- Encodings beyond the bounded set.
- Detection is pattern-based and cannot be complete. The authorization boundary remains deterministic policy and taint.
