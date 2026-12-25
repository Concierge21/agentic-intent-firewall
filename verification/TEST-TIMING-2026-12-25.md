# Tests that guessed the time

2026-12-25, by the author of the code. Reason: CI of `fa8bcd3` failed twice for the ordinary user, each time in another test, while the same commit passed as root.

## The two that failed

| Test | It assumed | Now |
|---|---|---|
| `test/security/audit-attacks.test.ts`, Q6 | 50 to 150 ms after asking, the outside call is under way | It waits for the call itself; the call ends when the test says so |
| `test/sqlite/multiprocess.test.ts`, eight processes, the same operation | all eight have asked before a payment of 300 ms is over | The first payment stays open until each process has paid or been answered |

**Cause shown, not only supposed.** In throwaway copies the start of the outside call was made 300 ms slower, and the eight processes were let in up to 1.4 s apart. Old tests: 3 of 3 failed, both of
them, with the picture from CI. New tests: 0 of 3. (Heavy load on the processor alone did not bring the old failure back here: 14 of 14 passed.)

**The new tests still notice a missing protection.** Each rule was broken in a copy:

| Broken | Seen by |
|---|---|
| in-flight rule removed from the database question | eight processes: more than one payment under way |
| in-flight rule removed only from the claim transaction | the same |
| a replaced credential counts as a stop | Q6 |
| nobody watches for a stop during the call | Q6. **The first version of the new test missed this one**: it accepted AIF's ten-second limit as an answer. It now demands that the stop itself was the reason |
| the connection is not cut | Q6 |
| the late answer is not written down | Q6 |

Two controls stay in the suite for good: eight workers without the in-flight rule are seen with eight payments under way at one moment, and an engine that takes a replaced credential for a stop is noticed.
What remains real in the eight-process test: eight operating-system processes, one database file, released together. Only the end of the payment is decided by the test.

## The rest of the suite
Every fixed wait was read. Eight more guessed that something had happened, and now wait for it: `concurrency` (2), `audit-findings`, `own-account`, `isolation` (2), `boundary`, `crash` (two workers die after ten payments each, not after 600 ms),
`stolen-credentials` (three processes at work), `failure` (3 uses). None lost an assertion; `concurrency` gained two.

Left as they are, with the reason:

| Where | Why a time is right |
|---|---|
| `crash` 300 to 700 ms; `independence`, `sealed-backup` 1.5 to 2.5 s; `boundary` 1.2 and 1.5 s | time has to pass for something to become old, or to show that nothing happens. A slow computer cannot make them fail |
| `remote` 300 ms, `connector-host` 200 ms, `local` 400 ms | they show that nothing is sent. A slow computer could hide a fault here, never invent one |
| `executions` 200 and 250 ms | waits and work use the same clock in the same program, in a fixed order |
| `http/multiprocess` SIGTERM during a payment of 800 ms | begins when the payment is seen; has to send one signal within 800 ms |
| `security/concurrency` stop after 60 ms while 40 calls are fired | a real race on purpose; every order of events is a valid result, and it checks that the race took place |
| `password` 100 ms lag, `loginload` 1.5 s, Q6 cut within 400 ms | the time is the promise being tested. **They can fail on an overloaded computer** (see T-2 in `SECURITY_FINDINGS.md`) |
