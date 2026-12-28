# NTF-1 review: handoff to a second reviewer

## 1. Short summary

- Target: `5194f58fc42faa9be7bfc9f2e0d7444b21bb03ff` (public `main`). Parent: `18b1e07`.
- Verdict: **PARTIALLY VERIFIED**. No leak of AIF data through a notice found. Enforcement by convention, gaps in tests, audit, destination rules and availability.
- **INDEPENDENT THIRD-PARTY REVIEW: NOT ACHIEVED.** I am a separate AI reviewer agent started by the author's session. No human.
- Findings: 0 Critical, 0 High, 1 Medium (NTF-ARCH-1, architectural, documented), 6 Low (R01-R06), 9 Informational (R07-R15).
- Scenarios: 58; 39 PASS, 7 FAIL, 8 PARTIAL, 4 UNVERIFIED (see the matrix for what FAIL means).

## 2. Open questions

1. Can the 512 / 256 request slots be filled across organizations while notices hang? (H-1)
2. DNS rebinding and destination rules: does the owner want address checks for webhooks?
3. Does every Host Manager trigger put the expected bytes on the wire in a running manager?
4. Ordinary-user run, SQLite set, dashboard, examples, and the other 21 sabotage sets.
5. Behaviour with several processes on one database.
6. A real receiver: signature check and dropping repeats (by `workflow`, not only by `id`).

## 3. Reproduction

```
# review folder R with target/ (5194f58), parent/ (18b1e07), disposable/ (copy of 5194f58), each with npm ci
mkdir -p R/experiments && cp R/output/evidence/scripts/* R/experiments/      # the scripts expect to stand there
export TMPDIR=$(mktemp -d /var/tmp/rXXXX); chmod 1777 $TMPDIR; export AIF_ANCHOR_DIR=$TMPDIR/a; mkdir -m 700 $AIF_ANCHOR_DIR
cd R/experiments
node --no-warnings exp1_paths.ts target         # and: parent
node --no-warnings exp2_boundary_fuzz.ts
node --no-warnings --expose-gc exp3_transport.ts
node --no-warnings exp4_endless_body.ts webhook 50 40      # also: alert, webhook-500, control-consumed
node --no-warnings exp5_hostile.ts ; node --no-warnings exp6_orgs.ts
node --no-warnings exp7_availability.ts target   # run alone (timing); also: parent
node --no-warnings exp8_crash.ts target          # also: parent
node --no-warnings exp9_hostalerts.ts
node --no-warnings exp10_ops.ts target ; node --no-warnings exp10_ops.ts target async-crash
node --no-warnings exp11_inprocess_covert.ts
python3 exp12_mutate_runtime.py ; python3 exp14_survivors_runtime.py ; python3 exp15_dd49.py   # change only disposable/
node --no-warnings exp16_parent_original.ts parent    # and: target
cd ../disposable && python3 verification/mutate.py ../experiments/exp13_new_mutants.json --jobs 3
python3 verification/mutate.py ../experiments/exp13b_survivors_with_host_tests.json --jobs 2
python3 verification/mutate.py verification/mutants/ntf1.json --jobs 2
```

`run.py` is the wrapper that made the logs and `commands.jsonl`. Remove the temporary folder afterwards by its full name. All sends go to 127.0.0.1 or to an injected `fetch`.

## 4. For human judgement

- Is NTF-ARCH-1 (channel code in the AIF process) acceptable for production?
- Is the covert channel NTF-R06 acceptable, or should `category` and `risk` leave at all?
- Severity of NTF-R05 (audit and crash) for the owner's compliance needs.
- Whether "PARTIALLY VERIFIED" should become "VERIFIED — REVIEWED" after R01, R02 and the open tests are done. It should not change only by argument.

## 5. Status of the whole product

Unchanged by this review: 15 acceptance criteria not touched; criteria 13 and 14 stay FAIL; production stays NO-GO; NTF-1 stays PARTIAL.
