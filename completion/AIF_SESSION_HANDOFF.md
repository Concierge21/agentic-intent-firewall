# AIF session handoff: Session 1 → Session 2

## Start here (verify before trusting anything below)
1. `cat /home/claude/AIF_COMPLETION_DIR.txt`. Expected: `/home/claude/aif-completion-a855C7`.
2. `sha256sum /mnt/user-data/outputs/aif-command-center-batch7.4.zip`. Expected: `5d94457954f60f564407fca7f535c937ecf761198e115d169242df99b15f907a`. Note: the mandate text quotes `…af99…`, which is a typo (DEC-S1-01).
3. In `repo/aif`:
   - `git log --oneline` should show the `completion-s1` tag;
   - `git status` should be clean;
   - `npx tsc --noEmit`;
   - `node --test --test-timeout=120000 "test/**/*.test.ts"`. Expected: all pass, 375 tests (372 at `fba2471`, plus 3 added).
4. `sha256sum -c state/AIF_RELEASE_MANIFEST_SHA256.txt`, run from the workspace root.
5. If the workspace is gone (cloud sessions can be reset): restore it from `/mnt/user-data/outputs/aif-completion-session1.zip`. That zip holds the repository as a git bundle, plus the state and evidence. Verify it with `aif-completion-session1.SHA256SUMS`.

## Next tasks for Session 2, in priority order

1. **Decide DEC-S2-PENDING-01 and -02.**
   - Make intent contracts and `requestId` **mandatory** for state-changing actions. This is needed for criterion 2 and for logical-request deduplication.
   - Migrate the tests: add a default contract in `world()` and a `requestId` in `call()`. Keep the legacy behaviour only behind an explicit, audited compatibility flag, off by default.
2. **HTTP surface** for the new features: a contract on session open, a contract amendment route, `requestId` on agent submit, EIJ status for agents and administrators. Then run RBAC tests on the new routes.
3. **Agent-key expiry on `agentFor`** (OR-9), plus tests.
4. **Criterion 10:** add `iam` and `infrastructure` kinds, or classify those names into a high-impact kind (P-22). Make classification downgrades need a second administrator or approval (P-24).
5. **Criterion 12:** durable rate, loop and breaker counters (P-26). This needs migration 7, a memory equivalent, and the multiprocess test.
6. **Criterion 15:** tail-truncation detection (P-29). Store the audit head in the rollback anchor, or in a separate anchor file, and verify it at startup.
7. **Criterion 4:** a human principal in the token (P-9); a keyring and rotation for the signing key.
8. **Criterion 7:** decide the policy for plain PII in internal writes (P-15). Add per-organization configurable classifications.
9. **Criterion 8:** per-organization redaction rules; a synthetic leakage corpus (nested, split across fields, encoded, Unicode); measure leakage. Add a bypass corpus.
10. **Criterion 13:** a proper latency measurement: production defaults (not 1e9 limits); concurrency 1, 8 and 32; multiprocess SQLite; report p50, p95, p99 and the maximum, with the sample count, hardware and load. The preliminary S1 numbers show a p99 rise (0.338 to 2.079 ms): profile it.
11. **Criterion 14:** an MCP gateway. Implement a standards-based MCP proxy in front of the tool adapters, and test it with a local open-source agent and a sandboxed tool.
12. **Falsely declared provider capability test:** a stub declared P2 that does not deduplicate. Reconciliation must detect the duplicate.
13. **Mutation testing**, extended to the whole suite and to the 7.4 controls. Then build the RC1 evidence package.
14. **Provider evaluation:** blocked until the owner names providers and supplies sandbox credentials (EB-2).

## Do not
- Touch `baseline/aif` (pristine). Use `repo/aif-7.4-wt` for 7.4 comparisons.
- Open or clean the historical secret files or backups (cleanup is not authorized).
- Claim a PASS without independent verification. Claim Q59 or Q63 progress beyond what the evidence shows.

## Owner actions outstanding (not blocking Session 2 engineering)
- **Q67:** name the independent reviewer (EB-3).
- **QR15-5:** authorize a multi-host environment (EB-1).
- **EB-2:** name providers and supply sandbox credentials.
- **QR-NEW-5:** appoint a security assessor (EB-4).
- Confirm the 7.4 hash typo (DEC-S1-01).
- Accept the migration-6 re-targeting for Q59 (DEC-S1-15).
- **QR15-8:** decide on cleanup of the historical residue.
