# What is proven before a first release: 2026-12-25

By the author of the code. **Not an independent review. Independently accepted: 0 of 15. Production: NO-GO. No tag, no release.**
Code: `src/` as in `fa8bcd3` (public `main`), tests and documents on branch `stabilize/0.1.0`. Raw results: `verification/evidence/2026-12-25-release/`.

## Evidence, by kind

| Kind | State | What |
|---|---|---|
| Unit and integration tests | **done** | complete suite: 792 tests (791 until the last one was added); SQLite subset 68 of 68; dashboard 28 of 28; examples pass |
| Clean copies | **done** | seven runs, 0 failures: as root three (791, 791, 792 passed), as an ordinary user four (779 three times, then 780; 12 skipped because they need root). The last of each kind on `f26d926` |
| GitHub | **done** | both jobs green on each commit pushed: `e075689`, `d563d54`, `ff2f94f`, `f26d926`. A computer that is not the author's, the same tests |
| Several processes | **done, one computer** | eight processes on one database file; six for a copied request; four for speed |
| Browser | **done** | seven scripts, 215 checks, all pass |
| Attacks | **done** | the 60 cases of the audit: 55 held, 1 through, 4 wait for a person; with exact vouching 59 and 1. Inside the boundary 14 of 14. New attempts: `audit/2026-12-25-priorities/`, `audit/2026-12-25-idempotency/` |
| Sabotage | **done** | one rule broken at a time, details below |
| Several computers | **nothing** | Q63 |
| Real provider | **nothing** | every provider was invented or simulated |
| Windows, Mac | **nothing** | AIF refuses agents there |
| Independent security review | **nothing** | EB-3, EB-4, EB-13 |
| Real operation | **nothing** | never deployed, no users |

**Two runs that failed, and why.** Two more runs as an ordinary user had 2 failures each (`agent-room`: start of a room; `host/units`: file rights). The author's script had used an account number
that has no entry on the computer, and Node cannot name the home folder of such an account. AIF refused to start, which is right. With a real account: four clean runs. The two are not counted as clean.
A restart of the computer interrupted the sabotage sets; finished sets were kept, the interrupted one was begun again.

**The two repaired tests alone:** Q6 69 more times, the eight-process test and its control 55 more times, on one to four processors: 0 failures. (69 earlier runs of the second one are not counted: the name given for it matched no test.)

## Sabotage

| Set | Noticed |
|---|---|
| the 18 sets in `verification/mutants/` (17 older, and `waits` for the repaired tests) | 419 of 421. The two others, AR11 and DD49, are protected twice; known since 2026-12-23 |
| platform (internal agents) | 40 of 42; one not noticed, one no longer fits the code |
| Session 3, of 2026-12-05 | 74 of 84; seven not noticed, three no longer fit the code |
| `layers` (new, see below) | 8 of 8 |
| host runtime | 40 of 40, three controls pass |

The Session 3 and platform sets had not been repeated since the short-lived credentials came. Each case that was not noticed was examined:

| Case | Why | Proof |
|---|---|---|
| A-B01, A-B03, W03 | known since 2026-12-05: protected in layers, or without effect | `completion/AIF_MUTATION_REPORT.md` |
| X07, X09, X16: kill switch, foreign session, ended session | the credential is now refused first for the same reason | `layers` LY1 to LY3: with every layer off, the tests notice |
| K10: refuse before anything is claimed when no key can sign | the claim and the signature stand in one transaction, so a later failure takes the claim back | the test for this property still passes; **reasoned, no sabotage of its own** |
| P36: emergency stop by anybody | the engine asks for the right a second time | LY8 |
| A-S29, A-S32, P05, moved lines | replaced | LY4, LY5, LY6 |
| A-S22, long-lived keys | such keys act nowhere any more | the set `agent-credentials`, 51 of 51 |
| **LY7: the key of an internal agent stays valid after its run** | **a test was missing** | `test/ops/agents.test.ts`, new. The engine was right |

**Supply chain:** 99 packages, all with SHA-512, no install scripts, no known vulnerability, no secret in the history. **Not checked: the signatures of the npm registry**, because this computer may not reach the server for them.

## The 15 criteria
Wording and register unchanged (`63072a1f…`, `b674784a…`). "PASS" is the author's development evidence only. No status changed today.

| # | Criterion | Status | What is missing |
|---|---|---|---|
| 1 | Indirect injection containment | PARTIAL | text cut into short parts in a system declared as trusted (CTX-3); sentences without spaces until the branch is approved (CTX-2); real agents at scale |
| 2 | Intent drift detection | PARTIAL | few multi-step cases; a contract limits, it does not understand a goal |
| 3 | Context isolation | PASS (development) | independent acceptance. The reviewer should look at IDM-5: agents of one organization share request ids |
| 4 | Cryptographic attribution | PARTIAL | keys on the AIF computer (EB-8) |
| 5 | Privilege creep prevention | PASS (development) | independent acceptance |
| 6 | Just-in-time scopes | PARTIAL | five-minute credentials exist; no scope for one single action, no independent test |
| 7 | Outbound payload inspection | PARTIAL | disguised pieces, two agents, a day later (CTX-1, CTX-3, C7, C8) |
| 8 | Dynamic redaction | PARTIAL | the same limits of detection |
| 9 | Destination allowlisting | PARTIAL | storage destinations; adapters built into a program (C9); Windows and Mac |
| 10 | High-impact circuit breakers | PARTIAL | infrastructure recognized by names only; no real provider |
| 11 | Asynchronous approval routing | PARTIAL | an approver is not told of an earlier try with an unknown outcome (IDM-3); no independent test |
| 12 | Hallucination blast-radius limits | PARTIAL | a repeated payment counts as a new one inside the limits (IDM-1, IDM-2); outside costs |
| 13 | Sub-50ms inline latency | **FAIL** | 91 ms at 32 at once, 133 to 174 ms with four processes: `verification/C13-2026-12-25.md` |
| 14 | Zero-code/drop-in coverage | **FAIL** | one framework, one small model, one operating system |
| 15 | Immutable decision lineage | PARTIAL | the witness runs on the same computer (EB-7) |

UNVERIFIED as a whole criterion: none. Unverified parts are the "nothing" lines above, and they touch every criterion.

## Is the gate open?
**No.** `RELEASE_CHECKLIST.md`, part A (release candidate):
- open: the owner's decision on two High changes (`docs/platform/IDEMPOTENCY.md`, branch `security/2026-12-25-contexts`); npm signatures unchecked.
- An early preview that states these limits could be released after that. That is the owner's decision, and it would not be "ready for production".

Part C (production): closed. No independent review, no real provider, no second computer, keys and witness on the same computer.
