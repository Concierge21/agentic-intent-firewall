# AIF session handoff: after Session 3

Session 3 was the last planned engineering session. This handoff is for whoever continues: the owner, an independent reviewer, or a future engineering session. **Same-agent evidence throughout.**

## 1. Verify before trusting anything
1. `sha256sum -c aif-completion-session3-rc1.SHA256SUMS` in the outputs folder.
2. Unzip; `sha256sum -c aif-completion-session3-rc1.contents.sha256`.
3. `git clone aif-completion-s3-rc1.bundle aif && cd aif && git checkout completion-s3-rc1`.
4. `npm ci`; `npx tsc --noEmit -p .`; then the full suite and `npm run test:sqlite`. Expected counts are in `reproducible-build-s3-rc1-clean-clone.log`.
5. **Earlier archives are unchanged.**
   - The **Session 1 bundle lacks the four 7.4 fixture databases** (D-S2-7): copy them from the 7.4 zip.
   - RC2 and later bundles include them.

## 2. Decisions only the owner or reviewer can take
| Decision | Document | Status |
|---|---|---|
| Q59 step 3: Option A (re-target) or Option B (R12 as migration 8) | `AIF_Q59_DECISION_PACKAGE.md` | PENDING; recommendation B |
| Appoint independent reviewer (Q67) and assessor | — | EB-3, EB-4 |
| Multi-host environment | `AIF_Q63_GAP_AND_ARCHITECTURE_REPORT.md` | EB-1 |
| Provider sandboxes | `AIF_PROVIDER_CAPABILITY_MATRIX.md` | EB-2 |
| Key custody off-host (KMS/HSM or a key administrator) | — | EB-8 |
| Independent witness authority/host | — | EB-7 |
| Target hardware and latency workload | `AIF_PERFORMANCE_REPORT.md` | EB-9 |
| Frameworks and deployments that "drop-in" must cover | `AIF_MCP_INTEGRATION_REPORT.md` | EB-6 |

## 3. Engineering work remaining, in priority order
1. **Criterion 13:** a single-writer process (or a server database) for the durable path, with full EIJ, CAS and rollback-detection evidence, then re-measure 4×8 on target hardware.
2. **Criterion 14:** more frameworks and transports (HTTP/SSE MCP), a capable model attempting adversarial tool use, and orchestrator-level egress policy across hosts.
3. **Criterion 6:** short-lived agent credentials or leases.
4. **Criterion 11:** step-up re-authentication for approvers, and a resume API for approvals that outlive their session.
5. **Criterion 4:** rotate the approval and admin-token keys (still derived from the root key); move custody off-host.
6. **Criteria 7, 8:** the measured split-value false negatives (reordered, interleaved, more than 4 fragments, integer fragments, escaped fragments); per-org configurable pattern types; headers and attachments as tool concepts.
7. **Criterion 9:** storage destinations and buckets; make the egress client mandatory for live adapters.
8. **Criterion 10, 12:** IAM and infrastructure tool kinds instead of name heuristics; limits per tool and per risk class.
9. **Criterion 15:** run the witness under a separate authority, host and storage; encryption at rest.
10. **Mutation:** a test for the X18 race (rotation between pre-check and begin); reviewer-written mutants.
11. **Q59:** build migration 8 if Option B is chosen; then steps 4–11 with the reviewer.
12. **Q63:** everything multi-host (G-HA, REA, CKP, DCS, FENCE, epochs, terms).

## 4. Do not
- Overwrite earlier archives or touch `baseline/aif`.
- Clean historical secret residue without authorization (QR15-8).
- Claim independent acceptance, production readiness, zero-code coverage, provider exactly-once, restore-safe exactly-once, or immutability of a same-host chain.
