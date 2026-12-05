# AIF independent review package (prepared for, not by, an independent reviewer)

**Prepared by the implementing agent.** Nothing here is an independent review, and nothing certifies the code. The reviewer's job is to reproduce, challenge and decide; this package only makes that easy.

## 1. What to review
| Item | Value |
|---|---|
| Release candidate | `completion-s3-rc1` (git tag in the bundle) |
| Source commit, archive and file hashes | `AIF_RELEASE_MANIFEST_SHA256.txt`; `aif-completion-session3-rc1.SHA256SUMS`; per-file `aif-completion-session3-rc1.contents.sha256`; per-source-file `evidence/session3/source-tree-completion-s3-rc1.sha256` |
| Baseline | Batch 7.4 zip `5d94457954f60f564407fca7f535c937ecf761198e115d169242df99b15f907a`; tag `baseline-7.4` |
| Earlier candidates (unchanged) | `completion-s1`, `completion-s2-rc1` (superseded), `completion-s2-rc2` |

## 2. Architecture in one page
1. Agents reach AIF over REST or MCP (stdio or Unix socket). AIF holds every downstream credential.
2. **Authorize:**
   - authenticate the agent key (expiry, epoch);
   - mandatory intent contract and request id;
   - inspection: grants, scope, classification floors, taint, DLP, destinations, amounts, cumulative limits, rate, loop, breaker;
   - approval if required;
   - a single-use execution token from the keyring's token key.
3. **Execute:**
   - token checks (kid, overlap, revocation, epoch, args hash, contract version, principal);
   - one durable transaction: claim + EIJ dispatch CAS;
   - adapter call (egress client where used);
   - settle + redaction record, durable;
   - the stored outcome served on identical retries.
4. **Lineage:**
   - per-org hash chain signed with the audit key;
   - checkpoints signed with the checkpoint key;
   - optional witness: a separate Ed25519 key, its own chain and sequence, receipts held by AIF.
5. **Storage:** SQLite (WAL, `synchronous=FULL`) with an external rollback anchor; guarded writes; append-only triggers; migrations 1–7 checksum-pinned.

## 3. Trust boundaries and assumptions
See `AIF_THREAT_MODEL_AND_RESIDUAL_RISKS.md`. Key assumptions to challenge:
- **The host operator is trusted.** Keys, database and audit share one host (EB-5, EB-8).
- **The witness is independent only if separately administered** (EB-7). Here it ran on the same host.
- **Agents are contained by deployment.** The sandbox shown is one host's namespaces or a local Docker container, not an orchestrator policy.
- **Providers give no exactly-once guarantee unless verified.** None were verified (EB-2).
- **AIF cannot guarantee exactly-once external side effects from a local journal.** Dispatched requests may take effect late without provider-side fencing.

## 4. Acceptance requirements
- `AIF_CHECKLIST_TRACEABILITY_MATRIX.md`: Stage 1 capabilities, unchanged, with Session 3 status and evidence per capability.
- `AIF_15_CRITERIA_ACCEPTANCE_REGISTER.md` and `.json`: proposed development statuses; **production NOT ACCEPTED** for all 15.

## 5. Retest instructions
```sh
unzip aif-completion-session3-rc1.zip -d r && cd r
sha256sum -c aif-completion-session3-rc1.contents.sha256
git clone aif-completion-s3-rc1.bundle aif && cd aif && git checkout completion-s3-rc1
npm ci && npx tsc --noEmit -p .
node --test --test-timeout=120000 "test/**/*.test.ts"     # expected 463/463
npm run test:sqlite                                       # expected 67/67
AIF_REPO=$PWD MUTLOG=/tmp/mut completion/s3/mutate-s3.sh  # expected 80 killed / 4 survived (see mutation report)
completion/s3/latency-matrix.sh . /tmp/lat.jsonl && python3 completion/s3/latency-table.py /tmp/lat.jsonl
sudo [AIF_SANDBOX_MODE=docker] sandbox/run.sh <agent-env> <out>   # see BUILD_AND_VERIFY_S3.md §5
```

## 6. Results to reproduce, and where they are
| Topic | Document | Logs |
|---|---|---|
| Tests | `AIF_SECURITY_VERIFICATION_REPORT.md` | `full-suite-6b21a1d.log`, `sqlite-suite-6b21a1d.log`, `tsc-6b21a1d.log` |
| Negative tests | `AIF_FAILURE_AND_NEGATIVE_TEST_MATRIX.md`; `test/session3/criteria-negative.test.ts` | — |
| Mutation | `AIF_MUTATION_REPORT.md` | `mutation-s3-final.log`, `mutation-s3-rerun-survivors.log` |
| Performance | `AIF_PERFORMANCE_REPORT.md` | `latency-*.jsonl`, `profile-*.log` |
| MCP and sandbox | `AIF_MCP_INTEGRATION_REPORT.md` | `agent-sandbox-run5-namespaces/`, `agent-sandbox-run6-docker/` |
| DLP | `AIF_DLP_VERIFICATION_REPORT.md` | full-suite diagnostics |
| Q59 | `AIF_Q59_DECISION_PACKAGE.md`: **PENDING OWNER/INDEPENDENT REVIEWER APPROVAL** | — |
| Q63 | `AIF_Q63_GAP_AND_ARCHITECTURE_REPORT.md`: OPEN, BLOCKED (EB-1) | — |
| Clean build | — | `reproducible-build-s3-rc1-clean-clone.log` |

## 7. Known defects, residual risks and external dependencies
- **Defects:** fixed ones are in `AIF_SECURITY_VERIFICATION_REPORT.md` §2. Open: none known in the code.
- **Open limitations:** the remaining-gap column of the acceptance register.
- **Residual risks:** `AIF_THREAT_MODEL_AND_RESIDUAL_RISKS.md`.
- **External blockers:** `aif_blocker_register.json` (EB-1 … EB-10).

## 8. Suggested reviewer challenges
1. Try to make a single request produce two provider effects, across processes and across a restore.
2. Try to execute without a matching contract, approval or token after any rotation, revocation or restore.
3. Try to exfiltrate a synthetic secret through tool results or arguments using shapes **not** in the corpora.
4. Try to get the sandboxed agent to any network route other than the AIF socket.
5. Rewrite AIF's database and keys together, then see whether the witness cross-check catches it.
6. Write your own mutants. In particular, test the X18 pre-check/begin race, which has no test yet.
7. Re-run the latency matrix on target hardware.
