# NTF-1: repair of the findings R01 to R05

Date: 2026-12-28. Branch `security/2026-12-28-ntf1-remediation`, started from `5194f58fc42faa9be7bfc9f2e0d7444b21bb03ff`. Not on `main`, not pushed.

## 1. Result

| Finding | State | In one sentence |
|---|---|---|
| NTF-R01 | **FIXED** | The protections of the delivery have tests against real local servers, and addresses and certificates are checked in one place |
| NTF-R02 | **PARTIALLY FIXED** | The three missed bypasses and all variations that were tried are found; other ways stay possible |
| NTF-R03 | **FIXED** | A failing channel no longer ends the program, and its failure is recorded |
| NTF-R04 | **FIXED** | Each alert that is given up leaves a safe record |
| NTF-R05 | **FIXED** with SQLite | A notice survives a crash; the receiver can get it twice; "unknown" stays "unknown" |
| NTF-R06, NTF-ARCH-1 | **OPEN** | Not part of this work |

**All of this was built and tested by the same author. Nobody else has examined it.** So:

- NTF-1 stays **PARTIAL**, and the verdict of the review stays **PARTIALLY VERIFIED**.
- Production stays **NO-GO**. No custom webhook in production. `onDeviation` stays `BLOCK`.
- No acceptance criterion was changed or raised. Criterion 13 stays FAIL.

The review of 2026-12-27 is in `verification/ntf1-review-2026-12-27/`, unchanged. The reviewer was a separate AI model, no human. It is not an independent third-party review.

## 2. R01: protections without a test

- **Original issue:** following redirects, removing the time limits or trying again after a permanent refusal was not noticed by any test.
- **Cause:** webhook and alerts had a sender each. The tests replaced the connection by a function, so nothing that happens on a connection was tested.
- **Repair:** one sender, `src/notification-delivery.ts`. It checks the finished bytes, the address, the certificate and the time itself.
- **Files:** `src/notification-delivery.ts` (new), `src/notifier.ts`, `src/host/queue.ts`, `src/host/config.ts`, `src/notification-boundary.ts`.
- **Tests:** `test/security/notice-delivery.test.ts`: real HTTP and HTTPS servers on this computer, with certificates that are right, unknown, for another name and out of date.
- **Policy for private addresses (new):** refused also over https, unless `allowPrivateNetwork` is set. Metadata and link-local addresses are refused always. The name is looked up once, and the connection goes to exactly the address that was checked.
  - *Security:* a name that is led to an inner address later reaches nothing.
  - *Compatibility:* **a receiver in a private network gets nothing until the owner sets it.** The audit says `DESTINATION`.
- **Limits:** no real receiver on the internet was tried. `fetchImpl`, meant for tests, skips the check of the address.

## 3. R02: one way out, by habit only

- **Original issue:** a new `fetch` in the Host Manager (RV9, RV10) and the approval sent under another name for `fetch` (RV11) were not noticed.
- **Cause:** the only guard was a text search, and it left out exactly the files that were allowed to send. Nothing watched while the program ran.
- **Repair, three layers:**
  1. The sender refuses anything that is not a complete notice or alert, whoever calls it.
  2. `test/support/ways-out.ts` reads the whole source with TypeScript's own parser. It compares every way out with a list in which a person gave a reason (`ways-out.json`). New, changed and missing ones make the test fail.
  3. `src/netguard.ts` refuses unknown connections while the program runs: for the engine during an agent's request, for the Host Manager always. The refusal is recorded (`own_connection.refused`).
- **Files:** `src/netguard.ts`, `src/gateway.ts`, `src/host/main.ts`, `src/host/manager.ts`, `src/host/gate.ts`, `src/host/connectivity.ts`; `test/support/ways-out.ts`, `ways-out.json`, `bypasses.ts`.
- **Tests:** `test/security/notice-bypass.test.ts` puts each bypass into a copy and reads it. `test/security/notice-bypass-run.test.ts` starts the changed copies and watches a receiver. Its control: without layer 3 the bypass really arrives.
- **Guard weakened on purpose:** sabotages S1 to S13 and G1 to G8 (`verification/mutants/ntf1-remediation.json`).
- **Why only in part:** the list of what is outside its reach is in `NTF1_REMAINING_RISKS.md`, section 2. The most important: code outside an agent's request in the engine's server is only found by reading, and a person has to read the reasons in the list.

## 4. R03: a failing channel of the internal agents

- **Original issue:** an asynchronous `onNotify` that failed ended the program.
- **Cause:** the promise was not looked at, so its error had no owner.
- **Repair:** `src/ops/notices.ts`. The agent goes on at once. At most 32 notices wait, 20 seconds each.
- **What the journal guarantees:**

| Entry | Meaning |
|---|---|
| `notice.queued` | Accepted. Says nothing about delivery |
| `notice.delivered` | The channel says so |
| `notice.failed` | Certainly not delivered: too many waiting, stopped, or the channel says it never sent |
| `notice.unknown` | No answer, an error, an answer without a result, or the program stopped |

- **Files:** `src/ops/notices.ts` (new), `src/ops/broker.ts`. **Tests:** `test/ops/notice-channel.test.ts`.
- **Limits:** nothing is tried again. A channel that computes without a pause stops the whole process.

## 5. R04: refused alerts disappeared

- **Original issue:** a refused alert was dropped and nobody was told.
- **Cause:** the reason stood only in the queue's own table.
- **Repair:** each alert that is given up leaves one record: kind of event, `host` as its place, a reason code, the time, the delivery id, the number of tries, and the end (not sent, failed, unknown). Fixed words only; neither the alert's text nor an error message.
- **Files:** `src/host/queue.ts`, `src/host/manager.ts`. **Tests:** `test/host/alerts.test.ts`, with missing, broken and hostile alerts.
- **Limits:** alerts belong to the computer's owner, so there is no organization to name. If the journal cannot be written, the alert stays in the queue.

## 6. R05: a crash during delivery

- **Original issue:** after a crash there was no record of the notice and no second try.
- **Cause:** the record was written after the delivery, and the notice existed in memory only.
- **Repair:** `src/notice-desk.ts` and a new table (database step 13, nothing existing is changed).

| Required property | How | Tested |
|---|---|---|
| Written down before sending | In the same transaction as the approval | Process killed at 6 points |
| Safe id | Random, the same for every try | Yes |
| Tries are limited | 3 rounds; the tries within a round are limited too | Also when each process is killed |
| Right after a restart | The next process goes on with it | Yes, also when nobody asks anything |
| No false "delivered" | Only an answer of the receiver makes it `DELIVERED` | Yes |
| Unknown stays unknown | `UNKNOWN` after an interrupted round | Yes |
| No raw data stored | Only the checked bytes, with a keyed hash | Yes, also with changed rows |
| Organizations apart | Bound to organization and receiver | Yes, also with a hanging receiver |
| Several processes | A claim for a limited time | Six processes at once |
| Older copy of the database | Nothing is sent from it | Yes |

- **No "exactly once".** The receiver has to drop repeats by the id.
- **Files:** `src/notice-desk.ts` (new), `src/gateway.ts`, `src/ports.ts`, `src/backend.ts`, `src/sqlite/`. **Tests:** `test/security/notice-recovery.test.ts`, `test/sqlite/`.
- **Limits:** not with the memory backend; not for an own notifier without `destination`; an older AIF refuses the new database.

## 7. Every finding of the review

| ID | State | Where |
|---|---|---|
| NTF-ARCH-1 | OPEN | `NTF1_REMAINING_RISKS.md` |
| NTF-R01 | FIXED | Section 2 |
| NTF-R02 | PARTIALLY FIXED | Section 3 |
| NTF-R03 | FIXED | Section 4 |
| NTF-R04 | FIXED | Section 5 |
| NTF-R05 | FIXED with SQLite | Section 6 |
| NTF-R06 | OPEN | `NTF1_REMAINING_RISKS.md` |
| NTF-R07 the request waits for the channel | OPEN | Still at most 20 seconds |
| NTF-R08 late delivery, `attempts: undefined` | FIXED | All tries end before the boundary stops waiting; missing options get their usual values |
| NTF-R09 tries go on after withdrawal | PARTIALLY FIXED | After a restart the approval is looked at; within a running round it is not |
| NTF-R10 private addresses, changing names | FIXED | Section 2 |
| NTF-R11 two organizations, one address | OPEN | |
| NTF-R12 webhook not exported | OPEN | |
| NTF-R13 old statements in documents | FIXED | `CHANGELOG.md`, `PROJECT_STATE.md`, `SECURITY_FINDINGS.md` |
| NTF-R14 no running test for C2 | OPEN | |
| NTF-R15 a broken row holds back alerts | FIXED | Section 5 |
| H-05 slots used up by waiting requests | UNVERIFIED | Not measured |
| G-05 a name that changes its address | FIXED, tested with an invented resolver | No real DNS server was used |
| G-06 a real receiver | UNVERIFIED | Not permitted |

"FIXED" means: repaired and tested by the author. It does not mean verified.

## 8. What the work itself brought up

- The limit of 64 waiting notices was not strict at first; two requests at once could pass it. Repaired, with a test.
- The restart was started from two places, so no test missed one of them. The superfluous one was taken out.
- The guard did not see `(process as any)[...]`. The test did not notice, because it counted another finding in the same change. Both repaired.
- A refused connection of AIF itself was first shown as abnormal behaviour of an agent. It has its own name now.
- Going on with notices changed the error code of another protection after a restore. The complete suite found it; repaired.

## 9. Results

Everything below ran on commit `a2977573d5ff3387a01c1354a6a1fbf96571e0ab`, in a clean clone. The commit after it adds only these reports. Linux, Node 22.24, 4 processors, as root unless stated. GitHub's own checks did not run, because nothing was pushed.

Skipped as root: 1 test, the receiver in a private network (this computer has no such address). Skipped as an ordinary user: the same one, and 12 that need root or a second account.

| What | Command | Exit code | Result |
|---|---|---|---|
| Type check, clean clone | `npm run typecheck` | 0 | no errors |
| Complete suite, root, clean clone | `npm test` | 0 | 1123 tests: 1122 passed, 0 failed, 1 skipped |
| Complete rules with SQLite | `npm run -s test:sqlite` | 0 | 68 tests: 68 passed, 0 failed, 0 skipped |
| Dashboard | `npm run -s test:dashboard` | 0 | 29 tests: 29 passed, 0 failed, 0 skipped |
| Build | `npm run -s build` | 0 | no errors |
| Examples | `npm run -s test:examples` | 0 | no errors |
| Demo | `npm run -s demo` | 0 | no errors |
| Attack lab report | `npm run -s lab:report -- --markdown` | 0 | no errors |
| Guard for ways out | `node --no-warnings test/support/ways-out.ts` | 0 | no errors |
| Complete suite, ordinary user | `npm test` | 0 | 1123 tests: 1110 passed, 0 failed, 13 skipped |
| Browser: e2e-live | `node dashboard/test/e2e-live.cjs <folder>` | 0 | 58 checks passed, 0 failed |
| Browser: e2e-7.3 | `node dashboard/test/e2e-7.3.cjs <folder>` | 0 | 61 checks passed, 0 failed |
| Browser: e2e-7.4 | `node dashboard/test/e2e-7.4.cjs <folder>` | 0 | 49 checks passed, 0 failed |
| Browser: e2e-second-factor | `node dashboard/test/e2e-second-factor.cjs <folder>` | 0 | 24 checks passed, 0 failed |
| Browser: xss-check | `node dashboard/test/xss-check.cjs` | 0 | 8 checks passed, 0 failed |
| Browser: xss-check-7.3 | `node dashboard/test/xss-check-7.3.cjs` | 0 | 9 checks passed, 0 failed |
| Browser: xss-check-7.4 | `node dashboard/test/xss-check-7.4.cjs` | 0 | 6 checks passed, 0 failed |
| Browser: regression-7.1A | `node dashboard/test/regression-7.1A.cjs <folder>` | 0 | 37 checks passed, 0 failed |
| Type check of the dashboard tests | `npx tsc -p dashboard/tsconfig.node.json` | 0 | no errors |
| Files on notices, 10 times | see `NTF1_REMEDIATION_EVIDENCE_MANIFEST.json` | 0 | 10 of 10 runs ended with 0; each time 152 passed, 0 failed, 1 skipped. |
| Broken on purpose, 26 sets | `python3 verification/mutate.py verification/mutants/<set>.json --jobs 4` | see matrix | 735 of 737 noticed (the log says 736: test matrix, section 7) |

## 10. Speed

`audit/2026-12-28-ntf1-remediation/measure.ts`, three runs of each version in turn, one computer with 4 processors. Lowest and highest value of the three runs. These numbers compare two versions; they say nothing about criterion 13, which stays **FAIL**.

| What | Before (`5194f58`) | Now |
|---|---|---|
| Allowed request, SQLite, half are faster than, ms | 5.524 to 5.687 | 5.699 to 5.793 |
| the same, 99 of 100 are faster than, ms | 11.547 to 16.984 | 11.283 to 13.143 |
| Request that needs approval, webhook, SQLite, half, ms | 4.67 to 4.971 | 5.11 to 5.268 |
| the same, 99 of 100, ms | 10.873 to 11.355 | 11.01 to 11.37 |
| One notice to a server on this computer, half, ms | 0.283 to 0.369 | 0.266 to 0.288 |
| the same, 99 of 100, ms | 1.072 to 2.396 | 0.622 to 0.681 |
| 50 requests at once, receiver takes 50 ms, all done after, ms | 295 to 313 | 236 to 261 |
| Memory still held after 10,000 more notices, KB | 381 to 832 | 25 to 35 |
| After a stop: 1 unfinished notice sent after, ms | - | 6.7 to 7.2 |
| After a stop: 100 unfinished notices sent after, ms | - | 309.9 to 351.2 |

- **Time limit:** a receiver that never answers is given up after the limit (500 ms set, 501 to 502 ms measured).
- **Tries:** 4 tries with pauses of 50, 100 and 200 ms take 356 ms, as before.
- Writing the notice down costs about 0.4 ms for a request that needs approval, with SQLite.
