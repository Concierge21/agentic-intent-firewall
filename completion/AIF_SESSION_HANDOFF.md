# AIF session handoff: Session 2 → Session 3

Session 1 handoff: `state-archive/session1/AIF_SESSION_HANDOFF.md`. Everything here is **same-agent** evidence; nothing has been independently verified.

## Start here (verify before trusting anything below)
1. `cat /home/claude/AIF_COMPLETION_DIR.txt`. Expected: `/home/claude/aif-completion-a855C7`.
2. `sha256sum /mnt/user-data/outputs/aif-command-center-batch7.4.zip`. Expected: `5d94457954f60f564407fca7f535c937ecf761198e115d169242df99b15f907a` (the Session 1 mandate's `…af99…` was a typo, DEC-S1-01).
3. In `repo/aif`:
   - `git tag` shows `baseline-7.4` (`567d55f`), `completion-s1` (`6664d40`), `completion-s2-rc1` (superseded, not reproducible), `completion-s2-rc2`;
   - `git checkout completion-s2-rc2` (or branch `session2`); `git status` clean;
   - `npm ci` (offline cache may be needed; the lockfile pins `@modelcontextprotocol/sdk` 1.32.2);
   - `npx tsc --noEmit -p .` → exit 0;
   - `node --test --test-timeout=120000 "test/**/*.test.ts"` → **402 tests, 402 pass** at the RC;
   - `npm run test:sqlite` → **67 pass**.
4. `sha256sum -c state/AIF_RELEASE_MANIFEST_SHA256.txt` from the workspace root.
5. **Restoring Session 1 from its bundle:** the four `test/fixtures/*/*.db` files are missing from it (D-S2-7); copy them from the 7.4 zip.
6. If the workspace is gone: restore from `/mnt/user-data/outputs/aif-completion-session2-rc2.zip` (git bundle + state + evidence), verified with `aif-completion-session2-rc2.SHA256SUMS`. The Session 1 archive is kept unchanged beside it.

## What Session 2 delivered
DEC-S2-01 to DEC-S2-14 in `AIF_MASTER_DECISION_REGISTER.md`. Criteria: PASS 1 (dev), PARTIAL 12, FAIL 2 (13 measured, 14), UNVERIFIED 0.

## Defects found in Session 2 (all fixed, all same-agent)
| # | Defect | How found | Fix |
|---|---|---|---|
| D-S2-1 | New usage table broke B4-F6: amounts above 2^53 micro-units made SQLite reads fail closed | regression | read as `CAST(... AS TEXT)` and `BigInt` |
| D-S2-2 | `POST /v1/audit/checkpoint` reachable with `audit:read`: an AUDITOR could write to the audit log | RBAC matrix invariant "AUDITOR routes are GET only" | creation needs `integration:manage`; verification became a GET |
| D-S2-3 | In-flight request refusal told the agent an administrator must reconcile it | multi-process race analysis | message now says wait and query; reconcile only if UNKNOWN |
| D-S2-4 | Separation-of-duties fixture mutated the user map directly, which the SQLite store does not allow | SQLite subset | fixture uses the directory API (`ownerRole`) |
| D-S2-5 | Verification suite: a double-applier returning equal answers was not distinguished by the test (mutant S33 survived) | mutation | test asserts the specific check result; effects are counted |
| D-S2-7 | **Release packaging:** the repository `.gitignore` excludes `*.db`, so the four 7.4 fixture databases were never committed (since `baseline-7.4`, so the Session 1 bundle has the same gap). A clean clone of the first RC bundle failed 10 migration tests | clean-clone reproduction of `completion-s2-rc1` | fixtures force-added (byte-identical to the 7.4 manifest); `completion-s2-rc2` issued; `rc1` kept as a historical tag, marked not reproducible |
| D-S2-6 | Multi-process and chaos tests assumed containment codes only; with key-derived request ids the journal may refuse first, or a replay may answer | final regression (intermittent) | tests accept either refusal family; money and execution invariants unchanged |

## Next tasks for Session 3, in priority order
1. **Signing-key rotation and keyring** (criterion 4, OR-11). Separate keys for tokens, the audit chain and checkpoints; key ids in tokens and checkpoints; overlap window; tests for rotation during in-flight tokens.
2. **Criterion 13: durable-store latency.** SQLite p99 is 61.6 ms at concurrency 8 and about 1 s with 4 processes. Profile the write path (transactions per request, `busy_timeout`, WAL checkpointing, the counters table, journal writes). Re-run `bench/latency-s2.ts` with the same parameters.
3. **Criterion 14.** Run a real open-source LLM agent framework through the MCP gateway, plus at least one more MCP client; put the agent in a sandbox without other egress and prove it. Do **not** claim zero-code coverage from one demonstration.
4. **Criterion 8 and 7: split values** (OR-14) and a larger benign corpus for the false-positive rate.
5. **Criterion 15: an external anchor** for checkpoints with a key the audit administrator does not hold (depends on 1).
6. **Mutation:** extend beyond the 26 targeted mutants (operator-level tool across `src/`), and write the "other layer disabled" tests for B01 and B03 if the reviewer wants them (DEC-S2-14).
7. **Q59 step 3 decision** (DEC-S2-12) with the reviewer.
8. **Provider evaluation** with real sandboxes when EB-2 is resolved: run `verifyProvider` with an effect observer that reads the provider's own records.
9. **Independent review** of Sessions 1 and 2 (EB-3, EB-4).

## Mandate items not completed in Session 2
- Priority 2: **signing-key rotation** (not started).
- Priority 4: criterion 14 remains FAIL (no LLM agent, one client, no sandbox/egress proof).
- Priority 6: criterion 13 measured and **fails** for the durable store; mutation testing was targeted (26 mutants), not exhaustive across the suite.
- Q59 steps 1, 4–11 and all Q63 work: blocked (EB-1, EB-3).

## Do not
- Touch `baseline/aif` (pristine). Use `repo/aif-7.4-wt` for 7.4 comparisons.
- Open or clean historical secret files or backups (cleanup not authorized, QR15-8).
- Overwrite earlier archives in `/mnt/user-data/outputs`.
- Claim PASS without independent verification; claim restore-safety, provider-side exactly-once, immutability of the same-key audit chain, zero-code coverage, or any real provider class.

## Owner actions outstanding
- **Q67:** name the independent reviewer (EB-3).
- **QR15-5:** authorize a multi-host environment (EB-1).
- **EB-2:** name providers and supply sandbox credentials.
- **QR-NEW-5:** appoint a security assessor (EB-4).
- **DEC-S2-12:** decide whether Q59 step 3 is re-targeted to migrations 6–7 or R12 becomes migration 8.
- **EB-6:** choose the agent framework(s) for criterion 14.
- **QR15-8:** decide on cleanup of the historical residue.
