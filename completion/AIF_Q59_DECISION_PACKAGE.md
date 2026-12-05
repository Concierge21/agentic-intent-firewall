# Q59 decision package: what Q59 step 3 should mean

**Status: PENDING OWNER/INDEPENDENT REVIEWER APPROVAL.** The implementing agent prepared this comparison and makes a technical recommendation. It **does not decide**, and **Q59 is not closed** (UNMET).

## The question
Q59 step 3 ("migration build") was written against the Revision 12 design of **migration 6**, specified in `AIF_BATCH_A_FINAL_DESIGN_v4.md` §3.1. Its objects:
- `execution_bindings` (insert-only ledger binding, immutable);
- the `executions_binding_immutable` trigger;
- `tool_versions` (append-only tool history, backfilled);
- `tool_changes` (two-administrator change control);
- `trust_suspensions` (restore suspension of trust labels).

The completion sessions shipped two different migrations:
- **completion migration 6:** session intent contracts, session usage, execution intent journal;
- **completion migration 7:** journal outcome and agent, durable containment counters, org DLP policies.

Neither contains any R12 object. The number "6" is therefore taken by something else.

## Option A: re-target Q59 step 3 to completion migrations 6–7
## Option B: require the original R12 design, as migration 8

| Aspect | Option A | Option B |
|---|---|---|
| Migration ordering | Unchanged (1–7). | Appends 8. 1–7 stay frozen (checksums pinned). The R12 SQL is renumbered from 6 to 8; its `created_by = 'migration-6'` backfill marker would read `'migration-8'`. |
| Original R12 requirements | **Not met.** No execution binding table, no binding-immutability trigger, no tool version history, no two-administrator change control in the schema (P-24 is enforced in code only, not by triggers), no restore trust suspension. The R12 properties would be dropped, not re-targeted. | Met as designed, once built and tested (G1–G18 in v4 §3.3). |
| Compatibility with the completion schema | n/a | **Expected compatible, to be confirmed by G1–G18.** The ledger code updates only `state`, `started_at`, `finished_at` and `detail` of `executions` (`src/sqlite/stores.ts` lines 280, 293, 307, 318), which are exactly the columns R12's trigger leaves updatable. No completion migration alters `executions` or `tools`. P-24 (S2) would move from code-only to code + schema enforcement. |
| Rollback | Nothing new. | Forward-only like 1–7. Rollback = restore + lockdown, losing post-backup activity (v4 U5). The Session 3 lockdown now also invalidates agent keys. |
| Reproducibility | No change. | Same frozen-checksum discipline. Fixtures FX-1 and FX-2 (7.4) and a new fixture at schema 7 are needed for upgrade tests. |
| Fixture coverage | Existing fixtures cover 1–5 → 7 (migration4/5 tests). | Adds an upgrade from schema 7 → 8 and from 5 → 8 (through 6, 7). The four 7.4 fixture databases are now in git (D-S2-7). |
| Manifest coverage (Q59 step 5) | The root manifest would cover the completion migrations only. | The root manifest must cover migration 8's SQL and checksum, plus the nested fixture manifests. Same work in both options, with one more object in B. |
| Effect on the remaining Q59 steps | **Steps 4 and 6–11 lose their subject.** MG11–MG19 and the hardened MG20 were designed around R12's binding objects; with Option A they would need redesign against objects that do not provide the same properties. Step 2's authorization record would have to be re-issued for a different scope. | Steps 4–11 keep their designed meaning (fixture hashes, root manifest, content checks, negative controls, signed review, MG11–MG20, independent rerun), with migration numbers updated from 6 to 8. |
| Effort | None now; large redesign later. | Build migration 8 + G1–G18 (moderate; no external dependency); then the reviewer-dependent steps. |
| Risk | The criterion 15 lineage capability ("decision entry gains `executionId`", binding immutability) and the criterion 10 change-control capability remain code-only. | Risk of an unforeseen interaction with completion code, mitigated by G1–G18 and the full suite. |

## Technical recommendation (not a decision)
**Option B: implement the R12 migration-6 objects, unchanged in substance, as migration 8.**

Option A would silently drop R12 requirements while re-using their name. That is the kind of acceptance-weakening the program forbids. Option B preserves every R12 property and the meaning of the remaining Q59 steps; its cost is renumbering and the build itself.

**Not done in Session 3, deliberately.** Migration 8 was **not** built. Building it before this decision would pre-empt the reviewer. It is the first item in `AIF_SESSION_HANDOFF_S3.md` once the decision is made.

## What remains open in Q59 regardless of the option
| # | Step | Status |
|---|---|---|
| 1 | Independent reviewer named (Q67) | NOT DONE (owner action) |
| 2 | Explicit implementation authorization | Partly (mandates authorize local work; the specific Q59 authorization record does not exist) |
| 3 | Migration build | **This decision** |
| 4 | Exact fixture hashes pinned in separately reviewed test source | NOT DONE |
| 5 | Root manifest covers nested manifests | NOT DONE |
| 6 | Content checks against signed audit evidence | NOT DONE (signed checkpoints and witness receipts now exist; no review procedure uses them) |
| 7 | Negative controls | NOT DONE |
| 8 | Signed, structured review record | NOT DONE (needs the reviewer) |
| 9 | MG11 to MG19 | BLOCKED |
| 10 | Hardened MG20 | BLOCKED |
| 11 | Independent rerun | BLOCKED |

**Decision needed from:** the owner and the independent reviewer (EB-3). Record the decision as DEC-OWNER-Q59-3 in the decision register.
