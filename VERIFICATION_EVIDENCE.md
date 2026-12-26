# Verification evidence

2026-12-23. Made by the same AI agent that wrote the code, on one Linux computer (4 CPUs, Node 22). **Not an independent review.**
Older evidence: `completion/AIF_TEST_EVIDENCE_INDEX.md` and the reports it names.


**Newest, 2026-12-25:** all kinds of evidence, all 15 criteria and all sabotage sets in one place: `verification/RELEASE-EVIDENCE-2026-12-25.md`.

## Verdict
**C. ENGINEERING PARTIALLY COMPLETE — CRITICAL WORK REMAINS**

Criteria 13 and 14 fail and eleven others are partly met. Some of that is engineering that is not done yet (`ENGINEERING_ROADMAP.md`), not only
outside help. Independently accepted: 0 of 15. Production: NO-GO.

## Results
Tested in a new clone: `npm ci --ignore-scripts`, typecheck, dashboard build, complete suite with the dashboard tests, SQLite subset.

| Code | Suite + dashboard | SQLite |
|---|---|---|
| Migration checkpoint `b563517` | 550 of 550 (suite only) | 67 of 67 |
| Before the merges, `8615441` | 587 of 587 | 67 of 67 |
| The three High branches, each alone | 592, 592 (*), 596, all pass | 67 of 67 |
| All merged, with every fix of 2026-12-22 | 651 of 651 | 67 of 67 |
| With the resume of approvals, 2026-12-23 | 666 of 666 | 67 of 67 |
| With the second factor, 2026-12-23 | 692 of 692 | 67 of 67 |
| **Second factor required for everyone** | **695 of 695** | **67 of 67** |
| **Connector host** (`c658e11`, clean clone) | **707 of 707** | **67 of 67** |
| **Agent isolation** (`167e1de`, clean clone) | **715 of 715** | **67 of 67** |
| Isolation as the default (`b9583f5`, clean clone) | 725 of 726 (**) | 67 of 67 |
| **Audit findings repaired** (`0e1957d`, clean clone) | **741 of 741** | **67 of 67** |
| **Patterns per organization** (`1b2798f`, clean clone) | **745 of 745** | **67 of 67** |
| Short-lived agent credentials, first clean clone (`476baa2`) | 788 of 788 | **63 of 67** (***) |
| **Short-lived agent credentials** (`bce0773`, clean clone) | **789 of 789** | **68 of 68** |
| **Boundary around the engine, exact vouching** (first `3d9f5b7`; the final code: `README.md` of the checkpoint) | **811 of 811** | **68 of 68** |
| Preparation of 0.1.0 (`649ef74`, clean clone, 2026-12-24): 790 in the suite, 28 for the dashboard | **818 of 818** | **68 of 68** |
| Payments asked for twice (`b3c88cc`, branch, clean clone, 2026-12-25; not merged): `verification/PAYMENTS-2026-12-25.md` | 855 of 855 (suite only) | 68 of 68 |
| Payments, stored answers and contexts together, corrected (`015976c`, branch, clean clone, 2026-12-26; not merged): `verification/PAYMENTS-2026-12-26.md` | 955 of 955 (suite only) | 68 of 68 |

(*) The first run of one branch had 1 failure of 592: test T-2, which is sensitive to load (see `SECURITY_FINDINGS.md`). The repeat passed.
(**) The password test with a deadline of 150 ms failed while other work ran on the same computer. AIF refused the sign-in, which is the safe direction.
The test now allows one second; what it demands is unchanged. The complete suite was repeated with the next change, see below.
(***) Four rounds of random schedules failed: identical requests, decided in one commit, suspended the agent before the one admitted payment started, so
nothing was paid. That is the safe order. It also showed a real fault: the refused call kept its place and its amount until its token expired. That is
repaired and has its own test. The rounds still demand exactly one payment, and none only when the agent was suspended for the repetition.

**Tests that failed on the way, and what was done.** After SU-1, 7 tests failed because they widened authority with a token alone: they now send
the password, their assertions are unchanged. The keyring test lists all purposes, so it got the fourth. Nothing was skipped or loosened.

| Sabotage set, on the merged code | Noticed |
|---|---|
| engine-owner / approval-step-up / agent-lease | 10 of 10 / 16 of 16 / 18 of 18 |
| authority-and-egress | 28 of 28 |
| inspection-keys-backup | 21 of 21 |
| approval-resume (2026-12-23) | 16 of 16 |
| second-factor (2026-12-23) | 36 of 36 |
| default-deny (2026-12-23) | 50 of 50; first run 43, tests were missing for 7 |
| All six older sets again, with the second factor | all noticed, same numbers |
| audit-findings / host-agents / org-patterns (2026-12-23) | 34 of 34 / 11 of 11 / 11 of 11; first runs 28 / 9 / 11 |
| agent-isolation, fitted to the new code | 20 of 21; the one left is protected twice (`audit/2026-12-23-findings/README.md`) |
| All older sets again, after the findings were repaired | all noticed |
| agent-credentials (short-lived credentials) | 51 of 51; first run 44, tests were missing for 7 |
| audit-attacks (the five open attacks) | 33 of 33; first run 27 |
| unsent (a call refused before it is sent) | 4 of 4; first run 3, one check is made twice and the mutant removes both |
| All older sets again, with short-lived credentials | all noticed, except one in agent-isolation (20 of 21) and one in default-deny (49 of 50); both are protected twice |
| vouching (2026-12-23) | 17 of 17; first run 12, tests were missing for 5 |
| execution-boundary (2026-12-23) | 38 of 38; first run 34 of 37. Tests were missing for two (EB30, EB36), one check was made twice and went (EB37); later EB14 turned out to have been noticed only by chance, and has a real test now |
| All older sets again, with the boundary | all noticed, except the same two that are protected twice (AR11, DD49). audit-attacks has 30 cases now: three broke the vouching sentence that no longer exists; the set `vouching` replaces them |

**Found while testing the boundary.** Under fourfold load 4 of 12 runs of the boundary tests failed: a helper that built the room was taken for the agent, and a legitimate start was
refused (BY-6). Repaired; then 20 of 20 runs passed. One control run of the sabotage set failed because the test file came near its limit of 60 seconds under load;
this set has a longer limit now, so that slowness does not count as noticed. One failure of `test/agent-room/isolation.test.ts` during a sabotage run is **unexplained**;
30 repeats under sixfold load passed.

One clean clone (`885ca01`) had 1 failure of 811: a test server could not be reached. The cause was a firewall rule left by an aborted run of the boundary tests, on a port that another
test got by chance. The boundary tests now use ports the system does not hand out; the complete suite was repeated.

In agent-isolation a second case survived at first (AR19): the test used a spent ticket, so AIF refused for the wrong reason. It now uses a fresh one.
In default-deny (DD49) a suspended agent is now refused earlier, with its credential; the later check stays.

One case survived first and showed a real mistake: a damaged byte was counted as readable text. The code was corrected.
The host runtime's own long sabotage set (`completion/host/mutate-host.py`) was **not** repeated.

| Browser script, merged code | Checks |
|---|---|
| Live dashboard / 7.3 / 7.4 | 58 / 61 / 48, all pass |
| Script injection 7.2 / 7.3 / 7.4 | 8 / 9 / 6, all pass |
| Demonstration views 7.1A | 37, all pass |
| Second factor (2026-12-23) | 23, all pass |
| All eight, with short-lived credentials | 58 / 61 / 49, 8 / 9 / 6, 37, 24, all pass |
| All eight, with the boundary | 58 / 61 / 49, 8 / 9 / 6, 37, 24, all pass |

All of these were run again with the second factor required, with the same numbers, except 7.4: 49 (one check added).
With short-lived credentials four scripts failed at first, because they played the agent with a long-lived key. They now use a ticket and signed requests
(`dashboard/test/agent.cjs`); their checks are unchanged, and one was added.
And again after the audit findings were repaired: 58 / 61 / 49, 8 / 9 / 6, 37, 23, all pass.

**A failure in between (2026-12-23).** Script 7.4 once reported that a changed approval was sent (46 of 48). Cause: the test server changed the
record at its second read, so a poll could change it **before** the confirmation was opened. The confirmation then showed the changed record, and
exactly that one was sent. Forced on purpose, the checkpoint `completion-checkpoint-2026-12-23` behaves the same. A record that changes **after** the confirmation opened
is still never sent. The test server now changes it at a fixed moment; the assertions are unchanged, and the other order has its own check.

The 7.4 script first stopped half-way, at a different place each time. That was finding UI-1, a real fault in the page, not a weak test.

## Speed (criterion 13): still FAIL
4 processes, 8 requests at once each, SQLite. The criterion asks for under 50 ms at p99. Engine owner, 8 morning runs: 38.8 to 47.3 ms in seven,
71.3 ms in one. Evening, old and new code in turns: old 47.8 to 53.5 ms, new 47.4 to 63.0 ms. Causes: `verification/C13-ENGINE-OWNER.md`.

**With short-lived credentials it is about twice as slow** (same computer, same test, old and new code in turns): p50 44 to 47 ms before, 91 to 97 ms now;
p99 62 to 73 ms before, 117 to 137 ms now. One request alone: 6 ms before, 10 ms now. Each request now has a signature to check, a proof to use up and
the authority to read again, 82 database statements instead of 48. Two caches were tried, brought nothing and were removed.

## Supply chain
99 packages, all with SHA-512 from the public registry, no install scripts, 0 known vulnerabilities (one published during the day was fixed).
669 file versions in the history: no secret, and 2 reviewed test keys. **Not checked:** registry signatures (G-3).

## Evidence levels
| Level | State |
|---|---|
| Implemented, tested here, tested in a clean clone | yes, as above |
| Several processes on one computer | yes |
| Several computers | **no** (EB-1) |
| Real providers | **no**, simulated only (EB-2) |
| Independent review | **no** (EB-3, EB-4) |
| Production | **no** |

## Scorecard
The audit of 2026-12-23 lowered 1 and 2 (`audit/2026-12-23/REPORT.md`); the others are unchanged. "Reviewed" means independently: none.

| # | Criterion | Status | Main tests | What is missing |
|---|---|---|---|---|
| 1 | Indirect injection containment | PARTIAL (audit 2026-12-23) | `test/security/input-ai.test.ts`, `test/security/audit-attacks.test.ts`, `test/session3/criteria-negative.test.ts` | a strong model attacking it |
| 2 | Intent drift detection | PARTIAL (audit 2026-12-23) | `test/completion/session2-enforcement.test.ts` | larger multi-step set |
| 3 | Context isolation | PASS (development) | `test/completion/gateway-hardening.test.ts` | review |
| 4 | Cryptographic attribution | PARTIAL | `test/completion/keyring.test.ts`, `x18-rotation-race.test.ts` | keys elsewhere (EB-8) |
| 5 | Privilege creep prevention | PASS (development) | `test/http/rbac.test.ts`, `test/security/authz.test.ts` | review |
| 6 | Just-in-time scopes | PARTIAL | `test/http/agent-credentials.test.ts`, `test/security/stolen-credentials.test.ts` | several computers (EB-1); review |
| 7 | Outbound payload inspection | PARTIAL | `test/completion/dlp-corpus.test.ts`, `test/session3/dlp-split-corpus.test.ts`, `test/security/inspection-limits.test.ts` | known split gaps; patterns per organization |
| 8 | Dynamic redaction | PARTIAL | `test/session3/replay-redaction.test.ts`, `test/security/inspection-limits.test.ts` | patterns per organization |
| 9 | Destination allowlisting | PARTIAL | `test/session3/egress.test.ts`, `test/security/completion-controls.test.ts` | `test/connectors/connector-host.test.ts` isolates connectors on Linux; storage destinations; review |
| 10 | High-impact circuit breakers | PARTIAL | `test/completion/provider-boundary.test.ts` | tool kinds, real providers (EB-2) |
| 11 | Asynchronous approval routing | PARTIAL | `test/http/approval-decisions.test.ts`, `approval-step-up.test.ts`, `authority-step-up.test.ts`, `approval-resume.test.ts`, `second-factor.test.ts` | real notification channel; passkeys |
| 12 | Hallucination blast-radius limits | PARTIAL | `test/advanced.test.ts`, `test/http/multiprocess.test.ts`, `test/security/completion-controls.test.ts` | several computers (EB-1); review |
| 13 | Sub-50ms inline latency | FAIL | `verification/C13-PARTS-2026-12-23.md`, `bench/`, `test/owner/engine-owner.test.ts` | 100 ms at 32 calls at once; one engine for each organization; target hardware (EB-9) |
| 14 | Zero-code/drop-in coverage | FAIL | `test/completion/mcp-gateway.test.ts` | frameworks and platform (EB-6, EB-10). Nothing new this time |
| 15 | Immutable decision lineage | PARTIAL | `test/session3/witness.test.ts`, `test/sealed-backup.test.ts` | independent witness (EB-7) |

Threats, negative cases and limits for each: `THREAT_MODEL.md` and `completion/AIF_15_CRITERIA_ACCEPTANCE_REGISTER.md`.

## For an independent reviewer: repeat it
Start with `completion/AIF_INDEPENDENT_REVIEW_PACKAGE.md`. Then, in a new clone of the branch:

    npm ci --ignore-scripts
    npm run typecheck && npm run build:dashboard
    AIF_ANCHOR_DIR=$(mktemp -d) node --test --test-concurrency=2 "test/**/*.test.ts" "dashboard/test/*.test.ts"
    AIF_ANCHOR_DIR=$(mktemp -d) npm run test:sqlite
    node verification/supply-chain.mjs
    node dashboard/test/e2e-7.4.cjs "$(mktemp -d)"
    python3 verification/mutate.py verification/mutants/<set>.json --jobs 3

Do not take these results as proof. Break a rule of your own choice and see whether a test notices it.
