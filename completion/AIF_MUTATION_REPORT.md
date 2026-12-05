# AIF mutation report (Session 3)

**Same-agent evidence.** The mutants are hand-written: each disables or weakens **one** security control. This is not an exhaustive operator-level run (no Stryker-style tool is available offline). A mutant is KILLED when its test set fails, and SURVIVED when the set still passes.

## 1. How to reproduce
```sh
# from the workspace root, clean tree; or AIF_REPO=<clone>
MUTLOG=<dir> scripts/s3/mutate-s3.sh            # 84 mutants; one line per mutant; per-mutant logs in <dir>
scripts/s3/layer-isolation.sh <repo>            # B01 / B03 layer isolation, both backends
```

## 2. Runs and logs (`evidence/session3/`)
| Run | Commit | Mutants | Result | Log |
|---|---|---|---|---|
| Session 3, first run (2026-12-01) | `179efb7` | 63 | 55 killed, 7 survived, 1 not applied | `mutation-s3.log` |
| Interrupted (2026-12-05) | `5c8471f` | 47 of 84 | **invalid**: test-set variables unquoted, so multi-file sets ran only their first file (D-S3-8); the environment restart killed the run | `mutation-s3-INTERRUPTED-unquoted-sets.log` |
| **Full run, quoted sets** | `c692f14` | **84** | **76 killed, 7 survived, 1 not applied** | `mutation-s3-final.log`, `mutation-logs-final2/` |
| **Re-run of the 5 open cases** after new tests | `6b21a1d` | 5 | S31, X13, X16, X21 **killed**; X18 survived | `mutation-s3-rerun-survivors.log`, `mutation-logs-rerun/` |

**Final position: 84 mutants, 80 killed, 4 survived.** Every survivor is analysed below. The 84 are:
- part A: the 26 Session 2 mutants;
- 37 mutants for Session 3 controls:
  - keyring K01–K12;
  - DLP D01–D07;
  - egress E01–E05;
  - witness W01–W06;
  - MCP M01–M02;
  - Part 12 G01–G05;
- part X: 21 mutants for criteria 1–3, 5, 6, 9–12 and 15.

## 3. Coverage by control area (mandate Part 11 list)
| Area | Mutants |
|---|---|
| authorization / scope | X08, X09, X10, A-S32 |
| intent contracts | A-S17, A-S19 |
| request ids | A-S18, M01, M02, A-S21, A-S36 |
| replay prevention | A-B01, X15, X18, A-B02 |
| spend limits | A-B03, X11 |
| key verification | K01, K04, K06, K11, K12 |
| key revocation and expiry | K02, K03, K08, K09, K10 |
| rotation | K05, K07 |
| DLP | D01, D03, D04, D05, A-S27, X13, X14 |
| redaction | D02, D06, D07, A-S28, A-S29, A-S35 |
| destination allowlisting | X17, A-B05, E01–E05 |
| tool classification | A-S23, A-S24 |
| rate limits / loops / breakers | X01, X02, X03, A-S26, G03 |
| audit integrity | A-B04, X19, X20, A-S30, A-S31, W01–W06 |
| MCP enforcement | A-S32, M01, M02 |
| provider verification | A-S25, A-S33, A-S34, X21 |
| approvals | A-B02, X04, X05, X06, G04, G05 |
| sessions, kill switch, taint, injection, delegation, restore | X07, X16, X12, A-B06, G01, G02 |

## 4. Every survivor, with its exact mutation
| Mutant | Exact mutation | Real gap? | Disposition |
|---|---|---|---|
| **A-B01** token replay | `if (rec.state !== 'PENDING') return refuse('TOKEN_REPLAYED'` → `if (false) …` (pre-check in `execute`) | No | **Layered.** The `begin` CAS refuses the replay alone. `test/session3/layer-isolation.test.ts` disables each layer in turn on both backends: each alone stops sequential replay, and only the CAS stops concurrent replay under SQLite group commit. **Both off → breached** (DEC-S3-15). |
| **A-B03** spend limit | `tighten('BLOCK', 'DAILY_SPEND_LIMIT'` → `void (…)` (inspection) | No | **Layered (3 layers):** inspection, the in-transaction claim, and the `reserve` CAS. Each layer is shown effective alone; all off → breached (DEC-S3-15). |
| **X18** epoch at execute | removes `a2.epoch !== claims.epoch` from the in-transaction check | No | **Layered.** The pre-check `agent.epoch !== claims.epoch` (TOKEN_REVOKED) refuses a token issued before a key rotation; `survivors.test.ts` "X18 (layer)" proves the outer layer. The removed inner check only closes a rotation racing between pre-check and begin, the same shape as B01. A test for that race needs an injected pause between the two checks; **not written** (recorded for the reviewer). |
| **W03** receipt key | `if (!r \|\| typeof r.sig !== 'string' \|\| r.witness !== witnessId(pem)) return false` → `if (!r) return false` | No | **Equivalent.** The `witness` field is inside the Ed25519-signed body, which is verified against the pinned key, so another witness's receipt, or an altered id, fails anyway. A non-string `sig` throws inside the `try` and returns false. Documented by `survivors.test.ts` "W03". |

**Answered by new tests** (survived an earlier run, now killed):

| Mutant | Gap that was untested | Test |
|---|---|---|
| K03 | a retired token key past its overlap, with a token lifetime longer than the overlap | `survivors.test.ts` K03 |
| D05 | Luhn-valid digit runs with no card prefix are false positives | D05 |
| W06 | a self-consistent forged witness entry (hash recomputed) | W06 |
| G04 | retry back-off | G04 |
| X13 | `piiOutbound=block` was never asserted | X13 |
| X16 | the expired-session refusal code | X16 |
| X21 | a provider that deduplicates sequentially but races concurrent calls | X21 |
| A-S31 | target line moved by the keyring (it showed as NOT-APPLIED) | mutant retargeted to `if (!cv.ok)` |

## 5. Defects found by mutation
- **D-S3-8.** The harness passed test-set variables unquoted, so multi-file sets ran only their first file. Found when K03 "survived" a test that kills it. All call sites are quoted, and the affected mutants were re-run.

## 6. Limits
- Hand-written mutants; the operator-level space is not enumerated.
- The test sets are focused subsets, not the full suite, per mutant.
- A KILLED result shows a test notices the change, not that the control is sufficient.
- Same-agent: an independent reviewer should add mutants of their own.
