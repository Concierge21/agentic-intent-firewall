# Verification evidence

2026-12-22. Made by the same AI agent that wrote the code, on one Linux computer (4 CPUs, Node 22). **Not an independent review.**
Older evidence: `completion/AIF_TEST_EVIDENCE_INDEX.md` and the reports it names.

## Verdict
**C. ENGINEERING PARTIALLY COMPLETE — CRITICAL WORK REMAINS**

Criteria 13 and 14 fail, nine others are partly met, and three finished High changes wait for the owner. Independently accepted: 0 of 15. Production: NO-GO.

## Results
Each branch was tested in a new clone: `npm ci --ignore-scripts`, typecheck, dashboard build, complete suite with the dashboard tests, SQLite subset.
The older count of 550 leaves out the 27 dashboard tests.

| Code | Suite + dashboard | SQLite | Sabotage |
|---|---|---|---|
| Migration checkpoint `b563517` | 550 of 550 (suite only) | 67 of 67 | older sets, not repeated |
| `work/2026-12-completion` | 587 of 587 | 67 of 67 | X18 noticed |
| `high/c13-engine-owner` `30ea562` | 592 of 592 | 67 of 67 | 10 of 10 |
| `high/c11-step-up` `7a4a6dc` | 592 of 592 (*) | 67 of 67 | 16 of 16 |
| `high/c6-agent-leases` `155ef30` | 596 of 596 | 67 of 67 | 18 of 18 |
| All three High branches merged, in a throwaway clone | 612 of 612 | 67 of 67 | engine owner 10 of 10 |

(*) The first run had 1 failure of 592: test T-2, which is sensitive to load (see `SECURITY_FINDINGS.md`). The repeat with less parallel work passed.
Two sabotage cases (SU14, AL3) survived at first. SU14 was a badly made case; AL3 showed a missing test, which was added. Both were then noticed
in a run of that case alone.

| Browser script, work branch | Checks |
|---|---|
| Live dashboard / 7.3 / 7.4 | 58 / 61 / 45, all pass |
| Script injection 7.2 / 7.3 / 7.4 | 8 / 9 / 6, all pass |
| Demonstration views 7.1A | 37, all pass |

The 7.4 script on the step-up branch has 47 checks, all pass. The browser scripts were not run on the merged code.

## Speed (criterion 13): still FAIL
4 processes, 8 requests at once each, SQLite. The criterion asks for under 50 ms at p99.

| Setup | p99 |
|---|---|
| Today's code, 2 runs | 64.9 and 71.7 ms |
| Engine owner, 8 runs | 38.8 to 47.3 ms in seven, **71.3 ms** in one |
| Engine owner, 8 processes × 8 | 71.2 ms |

The cause of the slow run is not known. The engine then uses one CPU fully, at about 1,100 requests per second. Raw data is on the branch.

## Supply chain
99 packages, all with SHA-512 from the public registry, no install scripts, 0 known vulnerabilities. 567 file versions in the history: no secret, and 2 reviewed
test keys. **Not checked:** registry signatures (G-3).

## Scorecard
Status is unchanged for every criterion. "Reviewed" means independently: none.

| # | Criterion | Status | Main tests | What is missing |
|---|---|---|---|---|
| 1 | Indirect injection containment | PASS (development) | `test/security/input-ai.test.ts`, `test/session3/criteria-negative.test.ts` | a strong model attacking it |
| 2 | Intent drift detection | PASS (development) | `test/completion/session2-enforcement.test.ts` | larger multi-step set |
| 3 | Context isolation | PASS (development) | `test/completion/gateway-hardening.test.ts` | review |
| 4 | Cryptographic attribution | PARTIAL | `test/completion/keyring.test.ts`, `x18-rotation-race.test.ts` | keys elsewhere (EB-8), rotation of two keys |
| 5 | Privilege creep prevention | PASS (development) | `test/http/rbac.test.ts`, `test/security/authz.test.ts` | review |
| 6 | Just-in-time scopes | PARTIAL | `test/http/agent-lease.test.ts` (High branch) | approval, and leases required |
| 7 | Outbound payload inspection | PARTIAL | `test/completion/dlp-corpus.test.ts`, `test/session3/dlp-split-corpus.test.ts` | known split gaps |
| 8 | Dynamic redaction | PARTIAL | `test/session3/replay-redaction.test.ts` | patterns per organization |
| 9 | Destination allowlisting | PARTIAL | `test/session3/egress.test.ts` | mandatory client, storage |
| 10 | High-impact circuit breakers | PARTIAL | `test/completion/provider-boundary.test.ts` | tool kinds, real providers (EB-2) |
| 11 | Asynchronous approval routing | PARTIAL | `test/http/approval-decisions.test.ts`, `approval-step-up.test.ts` (High branch) | approval, second factor, resume |
| 12 | Hallucination blast-radius limits | PARTIAL | `test/advanced.test.ts`, `test/http/multiprocess.test.ts` | limits per tool and risk |
| 13 | Sub-50ms inline latency | FAIL | `bench/`, `test/owner/engine-owner.test.ts` (High branch) | reliable result, target hardware (EB-9) |
| 14 | Zero-code/drop-in coverage | FAIL | `test/completion/mcp-gateway.test.ts` | frameworks and platform (EB-6, EB-10). Nothing new this time |
| 15 | Immutable decision lineage | PARTIAL | `test/session3/witness.test.ts` | independent witness (EB-7), encryption, backups |

Threats, negative cases and limits for each: `THREAT_MODEL.md` and `completion/AIF_15_CRITERIA_ACCEPTANCE_REGISTER.md`.

## For an independent reviewer: repeat it
Start with `completion/AIF_INDEPENDENT_REVIEW_PACKAGE.md`. Then, in a new clone of the branch:

    npm ci --ignore-scripts
    npm run typecheck && npm run build:dashboard
    AIF_ANCHOR_DIR=$(mktemp -d) node --test --test-concurrency=2 "test/**/*.test.ts" "dashboard/test/*.test.ts"
    AIF_ANCHOR_DIR=$(mktemp -d) npm run test:sqlite
    node verification/supply-chain.mjs
    node dashboard/test/e2e-7.4.cjs "$(mktemp -d)"
    python3 verification/mutate.py verification/mutants/<set>.json --jobs 3     # on a High branch

Do not take these results as proof. Break a rule of your own choice and see whether a test notices it.
