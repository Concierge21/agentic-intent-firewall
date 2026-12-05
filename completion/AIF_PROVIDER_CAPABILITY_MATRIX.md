# AIF provider capability matrix

**Status, Session 2 (2026-12-01): NO REAL PROVIDER HAS BEEN EVALUATED. NO PROVIDER IS CERTIFIED.** Session 2 built the adapter contract and the verification suite and exercised them against stubs only.

## Classes (from R17RD)

| Class | Capability | What AIF can then guarantee |
|---|---|---|
| P1 | provider-enforced fencing, generation tokens or conditional operations | prevention of stale effects (after a newer request reaches the resource), plus deduplication |
| P2 | idempotency keys with a documented, verified retention period | deduplication within the retention period; late single effects remain possible |
| P3 | a query or reconciliation API only | AIF-side deduplication (EIJ) and detection |
| P4 | none, or unverified | AIF-side deduplication and containment only; high-impact operations need a human |

**Default.** An undeclared live adapter counts as P4 (`src/gateway.ts`, DEC-S1-11). With P3 or P4, financial and destructive operations give REQUIRE_APPROVAL.

**Session 2: effective class.** `effectiveProviderClass` = the **weaker** of the adapter's self-declaration and the operator attestation (`attestProviderClass`, or `attestFromVerification` from a `verifyProvider` report). A self-declared P2 with no attestation is treated by its declaration only where an operator explicitly attests it; a verification report that finds duplicates forces P4 regardless of declaration (DEC-S2-09).

## Adapter contract (Session 2, `src/adapters.ts`)

| Member | Required | Meaning |
|---|---|---|
| `name`, `mode` | yes | `simulated`, `unconfigured` or `live` |
| `execute(tool, args, ctx)` | yes | `ctx.stableIdempotencyKey` = `H(org | requestId | op_hash | v)`; must be forwarded to the provider unchanged on every retry |
| `validateResult` | yes | result shape check; a failure is FAILED_CLOSED |
| `providerClass` | optional | self-declaration only; never sufficient on its own |
| `queryOutcome(tool, args, ctx)` | optional | used by `reconcileUnknown` **only** for verified P1–P3 |

## Verification suite (`src/provider/verify.ts`) and what it was run against

| Check | Proves | Stub result (test/completion/provider-boundary.test.ts) |
|---|---|---|
| P2.same-key-same-body | one **effect** (counted by an effect observer, not by answers) | honest stub: pass; double-applier returning equal answers: **fail** (S33) |
| P2.same-key-different-body | a conflict, not a second effect | honest stub: pass |
| P2.concurrent-identical | concurrent same-key calls give one effect | honest stub: pass; false-P2 stub: fail |
| P2.retention-probe | behaviour after the retention window is recorded | expired-key stub: recorded; not verified P2 for that window |
| P1.older-generation-refused | stale fencing generation rejected | fencing stub: pass |
| P3.query-outcome | outcome queryable | query-only stub: pass |

| Scenario (mandate Priority 5) | Test | Result |
|---|---|---|
| False P2 declaration | `FALSE P2 declaration…` | verifies as P4; high-impact operations held |
| Expired idempotency key | `expired idempotency key…` | not verified P2 for that window |
| Response lost after acceptance | `provider accepted but the response was lost…` | UNKNOWN, never re-dispatched; settled only from a provider query |
| UNKNOWN on P4 | `P4 provider with an UNKNOWN outcome…` | manual HOLD; only an authorized human with a note |
| Reconciliation on unverified adapter | S34 test | never queried |
| Changed op under same request id | `changed operation under the same logical request id…` | refused before any provider call |

**A stub that verifies as P2 proves the suite works, not that any real provider is P2.**

## Inventory of the adapters that exist in the 7.4-derived code

| Adapter | Mode | Provider behind it | Declared class | Verified? |
|---|---|---|---|---|
| `SimulatedAdapter` (`src/adapters.ts`) | simulated | none (in-memory test double) | n/a: not a provider | n/a |
| unconfigured adapters | unconfigured | none; never executed | n/a | n/a |
| test doubles in `test/**` (`mode: 'live'`, `providerClass: 'P2'`, attested P2 by the fixture) | stub | none | P2 **as a stub fixture fact only** | **NOT a provider evaluation** |
| verification-suite stubs (`provider-boundary.test.ts`) | stub | none | various, deliberately including false declarations | suite self-test only |

No live provider integration exists in the code. The MCP gateway (Session 2) is an agent-side integration, not a provider integration.

## Evaluation procedure required before any provider is declared P1 or P2

For each provider **and each operation**:
1. **Documentation.** Collect the exact contract text for idempotency or fencing: key scope, retention, body-mismatch behaviour, ordering, conflict response codes.
2. **Sandbox verification**, with synthetic data only and the provider's sandbox:
   - (a) same key, same body, within retention: one effect, the original result returned;
   - (b) same key, different body: a conflict, not a second effect;
   - (c) same key after the retention period: record what happens;
   - (d) concurrent requests with the same key;
   - (e) a timeout after acceptance followed by a retry;
   - (f) for P1: a lower generation after a higher one is rejected atomically with the effect.
3. **Evidence.** Raw request and response logs and a hash manifest; the reviewer signs the classification.
4. **A falsely declared capability is a test case.** Done in Session 2 against stubs: a false P2 verifies as P4. Must be repeated against each real provider's sandbox.
5. **Run `verifyProvider`** against the sandbox with an effect observer that reads the provider's own records (not the adapter's answers), and attest only from that report.

**External permission needed:** sandbox accounts and credentials for each provider the owner wants supported. None is configured, and none was requested or created.

## Session 3 additions (synthetic providers only)
| Scenario | Test | Result |
|---|---|---|
| False **P1** claim (idempotent, no fencing) | `session3/provider-claims.test.ts` | verifies as **P2**; `P1.older-generation-refused` fails ("APPLIED (no fencing)") |
| False **P3** claim (query always APPLIED / always NOT_FOUND) | same | verifies as **P4** |
| Honest query-only provider | same | P3 |
| P4 fallback (nothing declared or offered) | same | P4 |
| Sequential dedup but concurrent race | `session3/survivors.test.ts` X21 | not P2 (`P2.concurrent-identical` fails) |
| Live HTTP provider in the sandbox | sandbox runs 5–6 | unverified ⇒ P4 ⇒ refund held for approval; paid once after approval |

**Still: no real provider evaluated or certified (EB-2).** A passing stub proves the harness only.
