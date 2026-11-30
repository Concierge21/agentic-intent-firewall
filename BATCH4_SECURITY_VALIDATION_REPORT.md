# BATCH 4 — Security Validation and Integration Testing: completion report

**Project:** Agentic Intent Firewall (AIF) enforcement core. **Batch:** 4 only (security validation and integration testing, as redefined by the owner's Batch 4 prompt; the dashboard planned in HANDOFF 3-O is not part of it). **Starting checkpoint:** `aif-enforcement-core-batch3.zip`, sha256 `afe45f4fbc4ac07ca574858d0a12c4d5a8878d481fc7c65125d058c0f388d37d`, unchanged. **Candidate:** `aif-enforcement-core-batch4-candidate.zip` (sha256 in `SHA256SUMS-batch4.txt` and the delivery message; it cannot contain its own hash). Full detail: HANDOFF.md, chapter "Batch 4 record" (4-A..4-J).

**What this report is not:** not an independent security review, not a compliance statement, and not a claim of complete security or production readiness. Every result below comes from a command that was executed; its log is in `aif-batch4-evidence.zip`. All tests use mock adapters and synthetic data.

## 1. Summary
- 46 new adversarial tests in `test/security/` (concurrency and kill -9 chaos, failure injection and recovery, authorization and tenant isolation, input and AI-specific attacks). No existing test file was modified (45/45 Batch 3 checksums match).
- **6 defects confirmed and fixed** (2 high, 1 medium-high, 1 medium, 1 low-medium, 1 low), each with a regression test that fails on the Batch 3 code and a mutant that re-introduces it.
- Starting checkpoint reproduced exactly before any change (270/270, 67/67, 0-of-6 reproductions, no mutant survived).
- Final verification on a clean extraction: every check passed — `tsc` exit 0; `npm test` 316/316 three times; `test:sqlite` 67/67 twice; 51/51 test-file checksums; migrations 1-5 unchanged; all reproductions 0; the 11 concurrency/crash/multi-process/security suites repeated 2-3 times with no failure; all four mutation scripts (98 mutants) none survived; benchmarks run.

## 2. Defects and remediation
| Id | Severity | Defect | Fix | Regression test(s) |
|---|---|---|---|---|
| F1 | high | SSRF guard bypass: trailing-dot internal names (`localhost.`, `metadata.google.internal.`), IPv6 literals embedding private IPv4 (IPv4-compatible, NAT64, 6to4), site-local and multicast IPv6, reserved IPv4 ranges (`198.18/15`, `192.0.0/24`, documentation ranges) | host normalization + full IPv6 decoding in `src/dlp.ts` | `[B4-F1]` ×2 (`input-ai.test.ts`) |
| F2 | medium | Multi-recipient destination judged by its last domain: an external recipient in a list counted as internal | `destinationDomains()`; external if ANY recipient is external (`src/gateway.ts`) | `[B4-F2]` |
| F3 | medium-high | A tainted session whose injection the regex detector missed could exfiltrate via `fetch_url`; external email was held only by the risk score | 2 default rules: `tainted-network-approval`, `tainted-disclose-external-approval` (`src/policy.ts`; existing published policies must be republished to get them) | `[B4-F3]` |
| F4 | high | A late provider success after an administrator resolved the execution FAILED was silently dropped: no audit, no incident, spend stayed released (daily limit could be exceeded) | `watchLateResult`: re-reserve, `execution.late_result_conflict`, incident `EXECUTION_RESOLUTION_CONFLICT`; confirmations audited (`src/gateway.ts`) | `[B4-F4]` ×2 + 4 related (`failure.test.ts`) |
| F5 | low | Cross-tenant/nonexistent approval revoke answered 409 instead of the uniform 404 (no disclosure, no change) | look-up in caller's org first (`src/http/server.ts`) | `[B4-F5]` ×2 (`authz.test.ts`) |
| F6 | low-medium | Unrepresentable amounts: executed on memory, opaque failure on SQLite; a daily total above 2^53 micro-units made every later decision fail closed | `MAX_AMOUNT` bound; `CAST(micro AS REAL)` read (`src/gateway.ts`, `src/sqlite/stores.ts`) | `[B4-F6]` ×2 |

No defect was left unfixed. No migration, dependency or existing test was changed.

## 3. Results (exact)
| `npx tsc --noEmit` | exit 0 |
| `npm test` ×3 | 316/316, 316/316, 316/316 |
| `npm run test:sqlite` ×2 | 67/67, 67/67 |
| `sha256sum -c` Batch 3 list (45 files) | 45/45 OK |
| `sha256sum -c` Batch 4 new files (6) | 6/6 OK |
| migration checksums 1-5 | identical to section 16 (1 `9e7cfa21…`, 2 `29c81fde…`, 3 `62e9741a…`, 4 `5807ded0…`, 5 `117bbf17…`) |
| `node repro/batch1-repro.ts .` (memory; and SQLite via `--import ./test/support/sqlite-default.ts`) | 0 of 6, 0 of 6 |
| `node --no-warnings repro/batch2_1-repro.ts .` | 0 of 6 |
| `node --no-warnings repro/d5-repro.ts . 8 20 db` | 0/20 rounds, 0/160 opens failed |
| `test/security/concurrency.test.ts` ×3 | 4/4 each |
| `test/security/failure.test.ts` ×3 | 15/15 each |
| `test/security/authz.test.ts` ×2 | 12/12 each |
| `test/security/input-ai.test.ts` ×3 | 15/15 each |
| `test/http/multiprocess.test.ts` ×3, `restore` ×2, `execution` ×2 | 7/7, 3/3, 18/18 each |
| `test/sqlite/multiprocess` ×3, `crash` ×3, `rollback-multiprocess` ×2, `persistence` ×2 | 10/10, 5/5, 5/5, 15/15 each |
| `python3 repro/mutation-check.py` | 10 caught, none survived |
| `python3 repro/mutation-check-sqlite.py` | 43 caught (incl. deterministic-only pass), none survived |
| `python3 repro/mutation-check-http.py` | 29 caught, none survived |
| `python3 repro/mutation-check-batch4.py` | 16 caught, none survived |
| benchmarks (`bench.ts`, `bench-http.ts`, `bench-sqlite.ts`, `bench-password.ts`) | all exit 0 (figures below) |
| stray worker processes after the battery | none |

## 4. Protection status
**Confirmed (tested here, repeatedly where concurrency is involved):**
- at most one execution per idempotency key and per approval, spend within the daily limit and equal to the non-FAILED reservations, no provider call twice for one execution — under 4 concurrent processes with random kill -9 (3 rounds, invariant audit of the database);
- token replay refused: within a process during the chaos runs, and across independent processes by the existing Batch 2/3 multi-process tests (one token sent to 4 server processes at once: one adapter call), re-run repeatedly here; two concurrent executes of one token run once;
- no execution begins after a committed kill switch or agent revocation (3 server processes, 40 concurrent executions);
- approval revoke vs consume: revoked and unpaid, or consumed and paid exactly once (10 rounds);
- UNKNOWN never releases a reservation; timeouts, resets, invalid replies and recording failures after a provider success all end UNKNOWN; retries refused until reconciled; database lock fails closed with nothing half-written;
- late provider success after a FAILED verdict is recorded, counted and raised (F4);
- tenant isolation across audit, agents, policies, approvals, executions and spend; "not yours" indistinguishable from "does not exist" (F5); unauthorized operations leave no side effect; separation of duties across all of a requester's credentials; immediate effect of role changes;
- SSRF guard for literal addresses and internal names (F1); multi-recipient DLP (F2); tainted exfiltration via network/external mail held for a human (F3); agent-supplied trust claims ignored; unexpected parameters refused before any adapter call; SQL injection inert on SQLite; amount bounds (F6).

**Partially tested:**
- prompt injection: detection is regex based and bypassable (homoglyphs, spacing, base64, non-English); containment through taint + policy is tested, detection quality is not claimed;
- DLP: pattern based; encoded/spaced PII passes (pinned);
- malicious tool output: tested for tools labelled `UNTRUSTED_EXTERNAL`; a tool mislabelled as trusted is not inspected (pinned);
- memory backend atomicity: no rollback (pinned; SQLite is atomic);
- AIF vs provider: AIF's side tested; the provider's idempotency is the provider's guarantee (mock modes A/B).

**Untested (no protection claimed):** MCP response poisoning, malicious MCP servers and tool poisoning (no MCP adapter exists); real payment/email/CRM/HTTP providers; DNS-based SSRF and DNS rebinding, redirects; TLS and reverse-proxy deployment; multi-host; PostgreSQL; LLM judge; coverage-guided fuzzing; large-scale DoS; timing side channels.

**Known limitations and remaining vulnerabilities:**
- **D-2:** after a wrong FAILED reconciliation, a non-idempotent provider can charge twice; AIF allows the retry by design (tested, mode B);
- F4 detection is in-process only: if the process that started the call has died, a wrong FAILED verdict is not detected by AIF;
- F3 rules only reach organizations that publish the new defaults; they also add approvals for legitimate tainted flows;
- sub-micro amounts round to zero; `MAX_AMOUNT` caps processable amounts;
- all Batch 3 limitations (HANDOFF 3-M): unaudited Argon2 implementation, per-process edge limits, lockout as DoS, restore caveats, no MFA/SSO, bearer tokens need TLS, no real adapters.

## 5. Deliverables
- `aif-enforcement-core-batch4-candidate.zip` — the candidate source archive for Batch 5 (code, tests, HANDOFF.md, README.md, this report).
- `aif-batch4-evidence.zip` — every log: baseline (Batch 3 checkpoint reproduction), staging battery, fresh-extraction check of the candidate, before-fix runs against the Batch 3 source, development defect logs, the battery script.
- `BATCH4_SECURITY_VALIDATION_REPORT.md`, `HANDOFF.md` (copies), `SHA256SUMS-batch4.txt` (sha256 of every Batch 4 deliverable).
- All Batch 1-3 deliverables in the outputs folder are unchanged (their sha256s are re-listed in `SHA256SUMS-batch4.txt`).

## 6. Next stage
Batch 5 = packaging and verification of this candidate, exactly as in HANDOFF 4-I. Not started.
