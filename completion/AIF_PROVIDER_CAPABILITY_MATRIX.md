# AIF provider capability matrix

**Status, Session 1: NO PROVIDER HAS BEEN EVALUATED. NO PROVIDER IS CERTIFIED.**

## Classes (from R17RD)

| Class | Capability | What AIF can then guarantee |
|---|---|---|
| P1 | provider-enforced fencing, generation tokens or conditional operations | prevention of stale effects (after a newer request reaches the resource), plus deduplication |
| P2 | idempotency keys with a documented, verified retention period | deduplication within the retention period; late single effects remain possible |
| P3 | a query or reconciliation API only | AIF-side deduplication (EIJ) and detection |
| P4 | none, or unverified | AIF-side deduplication and containment only; high-impact operations need a human |

**Default.** An undeclared live adapter counts as P4 (`src/gateway.ts`, DEC-S1-11). With P3 or P4, financial and destructive operations give REQUIRE_APPROVAL.

## Inventory of the adapters that exist in the 7.4-derived code

| Adapter | Mode | Provider behind it | Declared class | Verified? |
|---|---|---|---|---|
| `SimulatedAdapter` (`src/adapters.ts`) | simulated | none (in-memory test double) | n/a: not a provider | n/a |
| unconfigured adapters | unconfigured | none; never executed | n/a | n/a |
| test doubles in `test/**` (`mode: 'live'`, `providerClass: 'P2'`) | stub | none | P2 **as a stub fixture fact only** | **NOT a provider evaluation** |

No live integration exists in the code (Stage 1 finding for criterion 14).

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
4. **A falsely declared capability is a test case.** Declare P2 on a stub that does *not* deduplicate, and confirm that a duplicate is detected by reconciliation (planned FR, Session 2).

**External permission needed:** sandbox accounts and credentials for each provider the owner wants supported. None is configured, and none was requested or created.
