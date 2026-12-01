# AIF master decision register

**Canonical.** Session 1 of the completion mandate, 2026-11-30. Repo: `/home/claude/aif-completion-a855C7/repo/aif` (git).

**Authority for this work.** The owner's "AIF Autonomous Completion Mandate", Session 1 of 3 (uploaded 2026-11-30). It authorizes local implementation and testing in an isolated working copy. It does **not** authorize production deployment, paid infrastructure, real providers or external side effects. This is the first owner instruction that authorizes implementation since the superseded v4 authorization; it is recorded as **OWNER-AUTH-S1**.

Every decision lists: problem, options, selected approach, reason, security impact, evidence, reversibility, and whether owner or external validation is needed.

---

### DEC-S1-01: the authoritative Batch 7.4 hash
- **Problem.** The mandate quotes `5d94457954f60f564407fca7f535c937ecf761198e115d169242af99b15f907a`. The archive on disk hashes to `…242df99b15f907a`, which differs from the mandate in one character (`af` against `df`).
- **Options.** (a) Stop until the owner resolves the discrepancy. (b) Establish provenance from independent records.
- **Selected.** (b). Four independent records all carry the `…df…` value:
  - `SHA256SUMS-batch7.4.txt`, written with the release on 2026-11-07;
  - the Stage 1 traceability matrix;
  - the R17 baseline;
  - the R17 evidence logs.
  The `…af…` value appears only in the mandate text. **The authoritative hash is `…df99b15f907a`.**
- **Security impact.** None. The recomputed value is the one used throughout.
- **Evidence.** `evidence/session1/` and the outputs listing; the `git` tag `baseline-7.4`.
- **Reversible.** Yes.
- **Owner.** Should confirm that the mandate text has a typo.

### DEC-S1-02: the working copy and history
- **Selected.**
  - A fresh extraction of the verified 7.4 zip into `baseline/aif`. This copy is read-only by convention; its 173-file manifest is `state/baseline-7.4-file-manifest.sha256`.
  - A copy in `repo/aif`, where `git init` was run. The first commit `567d55f` is tagged `baseline-7.4`. Its only addition to the release is a `.gitignore` (`node_modules/`, `*.db`).
- **Rejected.** Reusing the STOP-1 candidate tree: it was never reviewed (RK-11).
- **Incident.** During P3b testing I added a test file and a `node_modules` symlink to `baseline/aif`. I removed them by exact path, and the 173-file manifest re-verified identical (`BASELINE-EXTRACTION-RESTORED`).

### DEC-S1-03: tool output is untrusted unless labelled trusted (criterion 1, P-4)
- **Problem.** In 7.4 an unlabelled tool's output never tainted the session.
- **Options.**
  - (a) Keep trusted-by-default.
  - (b) Untrusted unless labelled `TRUSTED_SYSTEM` or `OWNER`.
  - (c) Untrusted only for reads.
- **Selected.** (b). It is the fail-closed reading of "uncertain trust".
- **Security impact.** It removes the P-4 bypass. Sessions become approval-heavier until tools are labelled.
- **Test fixture change.** `test/helpers.ts` labels six tools `TRUSTED_SYSTEM`. `read_email` stays untrusted, and `fetch_url` stays unlabelled, so it is untrusted.
- **Reversible.** Yes.
- **Owner.** None needed; this is an engineering default.

### DEC-S1-04: a tainted session's state changes need approval (criterion 1, P-1)
- **Selected.** For any non-read action in a tainted session, the result is REQUIRE_APPROVAL (`TAINTED_STATE_CHANGE`). Suspected injection still gives BLOCK, as before.
- **Rejected.** Blocking outright, because that would make sessions unusable for legitimate mixed workflows.
- **Reversible.** Yes.

### DEC-S1-05: normalization and bounded decoding (criteria 1 and 7, P-3, P-16)
- **Selected.** A new `src/normalize.ts`, written fresh rather than taken from STOP-1. It applies:
  - NFKC;
  - removal of invisible and bidirectional characters;
  - folding of Cyrillic, Greek and fullwidth confusables;
  - removal of combining marks;
  - de-spacing of letter-separator obfuscation;
  - base64, hex, percent, `\u`, `\x` and HTML-entity decoding to depth 2, with at most 8 variants.
- Injection detection adds multilingual override and exfiltration signals for ES, DE, FR, PT, IT and Tagalog, and an `encoded-payload` signal.
- **Limitation.** Pattern detection stays incomplete. Taint remains the boundary.

### DEC-S1-06: the DLP floor (criterion 7, P-14)
- **Selected.**
  - Secrets in **any** non-read payload give BLOCK.
  - Sensitive data visible only after decoding gives BLOCK for outbound actions and REQUIRE_APPROVAL for other writes.
  - New patterns: JWT, inline password assignment, IBAN with a mod-97 check.
  - Object keys are now scanned as well.
- **Not done.** Plain PII in an internal write is still allowed. This is a stated policy choice; P-15 stays open as a configurable item (DEC needed in Session 2).

### DEC-S1-07: response redaction (criterion 8, P-18)
- **Selected.** `redactValue()` runs on every tool result before it is returned, unless a tool is registered with `resultRedaction: 'none'`. It:
  - keeps the structure;
  - masks matching patterns;
  - masks values under sensitive key names;
  - replaces a string whose sensitive content is visible only after decoding;
  - fails closed at depth 16.
- The audit receives counts only (`execution.result_redacted`).
- **Limitation.** No per-organization classification configuration yet. Model-provider traffic is outside AIF.

### DEC-S1-08: destinations denied by default (criterion 9, P-19)
- **Selected.** For outbound kinds (disclose, export, network), any recipient domain or URL host not on the organization's `trustedDomains` gives BLOCK (`DESTINATION_NOT_ALLOWED`).
- **Rejected.** REQUIRE_APPROVAL, which is weaker than "deny by default".
- **Test changes.** Two `test/enforcement.test.ts` expectations now encode the stricter result (PII to an unlisted domain, and a public unlisted URL), each with a comment.
- **Still open.** DNS resolution, redirects, rebinding, and validating the connection AIF actually makes. AIF has no egress client yet (Batch D).

### DEC-S1-09: intent contracts (criterion 2, P-5, P-6)
- **Selected.** A per-session, owner-authorized contract (`src/intent.ts`).
  - Contents: objective; allowed kinds, tools, resources and destinations; per-action and cumulative amount ceilings; action-count ceilings per session and per tool; an `onDeviation` setting.
  - Validation is strict, and unknown fields are refused.
  - The contract is checked at inspection, and the cumulative limits are re-checked inside the commit transaction.
  - Amendments use `amendIntentContract`: RBAC `session:open`, a version check, and an audit entry.
  - It is stored in migration 6 (`session_contracts`, `session_usage`), with triggers that keep usage monotonic and contracts never deleted.
- **Open.** Contracts are **optional** in this build. With no contract, the session behaves as in 7.4. Making them mandatory requires migrating every caller. This is **DEC-S2-PENDING-01**, and criterion 2 cannot PASS until it is decided.

### DEC-S1-10: the Execution Intent Journal, single-node form (R17RD RD-1, RD-6)
- **Selected.**
  - `requestId` on protected requests.
  - `op_hash = SHA-256(canonical({v:1, tool, args}))`.
  - A stable idempotency key `SHA-256(org | rid | op_hash | v)` is passed to adapters as `stableIdempotencyKey`. It is never derived from the sequence or `jti`.
  - The journal is migration-6 table `intent_journal`, keyed `(org_id, request_id)`.
  - The dispatch compare-and-set runs **in the same database transaction** as consuming the token. A trigger forbids re-dispatch, rewriting and deletion.
  - Inspection refuses `REQUEST_CONFLICT`, `REQUEST_ALREADY_EXECUTED`, `REQUEST_OUTCOME_UNKNOWN` and `REQUEST_FAILED`.
- **Honest scope.** Single node. The journal shares the ledger's database, so it does **not** survive a restore of that database from an older backup. The rollback guard refuses such copies, but the R17RD requirement that "request identity survives a restore" needs an independent journal (REA or CKP). That part is multi-host and **NOT BUILT**.
- `requestId` is optional in this build (**DEC-S2-PENDING-02**).

### DEC-S1-11: the provider-class policy
- **Selected.** For **live** adapters, an undeclared class counts as P4. Financial or destructive operations on P3 or P4 then give REQUIRE_APPROVAL (`PROVIDER_CLASS_INSUFFICIENT`).
- Simulated adapters are exempt, because they are not providers.
- Test doubles declared `mode: 'live'` in the existing tests were given `providerClass: 'P2'`, so that their subject (timeout, UNKNOWN, late-result semantics) is unchanged. **That declaration is a fixture fact about a stub, not a certification of any provider.**
- **No real provider is evaluated or certified** (`AIF_PROVIDER_CAPABILITY_MATRIX.md`).

### DEC-S1-12: a stored-record binding at execution (criterion 4, P-8)
- **Selected.** `execute()` compares the token's tool, argsHash, agent and session with the stored ledger record. A mismatch gives `TOKEN_RECORD_MISMATCH`.

### DEC-S1-13: agent key lifetime (criterion 6, P-12)
- **Selected.** `agentKeyTtlMs`, default 90 days, enforced at inspection. Rotation restores service.
- **Open.** The HTTP agent-identity path (`agentFor`) does not yet check expiry. That is for Session 2.

### DEC-S1-14: the password queue deadline (QR-NEW-2)
- **Finding.** The R17 source-inspection claim that a queued call can be refused "up to about one further deadline late" was **not reproduced**.
  - P3b, run against the unmodified 7.4 file, measured refusals at 1519 ms against a 1500 ms deadline, and 2258 ms against 2250 ms. **It PASSED.**
  - Reason: with FIFO order and one uniform timeout, every predecessor's deadline is earlier, so 7.4's deadline holds *implicitly*.
  - P3c also passed on 7.4, so the healthy-worker termination case was not triggered.
- **Selected anyway.** An explicit per-entry queue deadline and timer; settle-once entries; expired entries skipped at hand-off; the worker returned (not terminated) when the deadline has already passed at acquisition; spawn failure rejecting the waiting caller instead of throwing inside the `exit` handler.
- **Rationale.** The guarantee no longer depends on an unstated invariant, and the spawn-failure path is defined.
- **Severity downgraded** from "defect" to "robustness". The earlier R17 report overstated it.

### DEC-S1-15: migration 6 numbering
- **Problem.** R12 designed a different "migration 6" (binding columns) that Q59 steps refer to.
- **Selected.** The completion migration takes id 6. The R12 design is **not** implemented. Q59 step 3 ("migration build") must now be read as "the completion schema". This is recorded for the reviewer.
- **Owner/reviewer.** **Yes**: the Q59 reviewer must accept the re-targeting.

---

## Session 2 decisions (2026-12-01)

All Session 2 decisions are **same-agent**: made, implemented and tested by the implementing agent. None has been reviewed independently.

### DEC-S2-01: intent contracts and request ids are mandatory (criteria 2, 15; closes DEC-S2-PENDING-01)
- **Selected.** `requireIntentContract` and `requireRequestId` default to **true**. Every non-read action needs a session contract and a stable request id on every path (SDK, HTTP, direct `authorize`, MCP). Missing → BLOCK with `INTENT_CONTRACT_REQUIRED` or `REQUEST_ID_REQUIRED`. Reads are unaffected.
- **Exempt.** The policy simulator, because it never executes.
- **Opt-out.** Both options can be set to false by an operator. The opt-out is a configuration fact that must be disclosed, not a default.
- **Contract expiry.** `expiresAt` in the contract; an expired contract authorizes nothing (`INTENT_CONTRACT_EXPIRED`).
- **Version binding.** The token carries `cv` (the contract version). An amendment after authorization makes execution fail with `INTENT_CONTRACT_CHANGED`.

### DEC-S2-02: request identity derived from the idempotency key
- **Selected.** If the client gives no `requestId`, the stable id is `'idem.' + sha256(agentId \0 idempotencyKey)[0:40]`. An explicit `requestId` wins.
- **Rationale.** Clients that already send idempotency keys get EIJ protection without a code change. Per-agent derivation prevents one agent from colliding with another's id.
- **Consequence found in the final regression.** A same-key copy racing the original may be refused by the journal (`REQUEST_ALREADY_EXECUTED`, `REQUEST_OUTCOME_UNKNOWN`, `REQUEST_CONFLICT`) instead of containment (`DUPLICATE_OPERATION`, `IDEMPOTENCY_KEY_REUSE`), depending on read order across processes. Both are refusals; the provider still sees exactly one call. The multi-process and chaos tests were updated to accept either code family; their money and execution invariants were not relaxed.

### DEC-S2-03: a COMPLETED request returns its stored outcome
- **Selected.** An identical retry (same agent, same session owner agent, same `op_hash`) of a request whose journal state is COMPLETED returns the original stored outcome with status EXECUTED and the reason `REQUEST_REPLAYED`. Nothing executes again.
- **Limits.** The stored outcome is the **redacted** result, capped at 64 KB (`storableOutcome`); written once (trigger `intent_journal_outcome_once`). A different agent, a different op, or a suspended agent gets no replay.
- **Containment.** Replays count toward the rate and loop limits, so replay cannot be used to probe without limit.
- **Not claimed.** This is not provider-side exactly-once. It holds only while the journal is intact; it is **not restore-safe** (a database restored to an earlier point loses COMPLETED rows).

### DEC-S2-04: P-9 human-principal binding
- **Selected.** `openSession` requires the principal to be a real user of the org. The token carries `hp`. Execution re-checks the principal against the stored session, the user directory and disabled users (`PRINCIPAL_INVALID`).

### DEC-S2-05: agent key expiry on every agent path (OR-9; closes the DEC-S1-13 open item)
- **Selected.** `agentFor` (used by status, approval status, content ingest and MCP) enforces `agentKeyTtlMs` like inspection does.

### DEC-S2-06: P-22 classification floors and P-24 loosening
- **Selected.** Tool names matching IAM/infrastructure/delete patterns cannot be registered below `destructive`; money names not below `financial`. Re-registering an existing tool with a lower kind or weaker approval needs `loosenApprovedBy`, a second, distinct administrator with `policy:write`. Both are audited.
- **Limit.** Name-based floors are a heuristic backstop; a tool can be named to avoid them. The real control remains administrator review of the registration.

### DEC-S2-07: P-26 durable containment counters (migration 7)
- **Selected.** Rate, loop and breaker events go to `containment_events` through `CounterPort`. Memory backend: `MemoryCounters`. Counters survive restart and are shared by processes on one database. Pruned by `pruneCounters`.

### DEC-S2-08: P-15 and organization DLP policy
- **Selected.** Default `piiInWrites: 'approve'`: PII in an internal write needs human approval (`DLP_PII_WRITE`). Org policy can set `block`. `piiOutbound` and org terms (`DLP_ORG_TERM`) likewise. Org terms are also redacted from results. The audit records only a hash of the term list.
- **Alternatives rejected.** `allow` by default (the 7.4 behaviour) — rejected as the criterion 7 gap. `block` by default — rejected because ordinary CRM writes contain PII and would be unusable.
- **Pinned limitation.** A sensitive value split across two fields is not reassembled; a test pins this so a future fix is visible.

### DEC-S2-09: provider verification and attestation
- **Selected.** `verifyProvider` runs behavioural checks against an adapter (same key/same body counts **effects**, not answers; same key/different body; concurrent identical; retention probe; older fencing generation refused; query outcome). The effective class is the **weaker** of the adapter's self-declaration and the operator attestation from a verification report.
- **Reconciliation.** `reconcileUnknown` queries the provider only for verified P1–P3. P4 stays on manual HOLD; only an authorized human with a note can settle it.
- **Not claimed.** All runs used stubs. **No real provider has been verified or certified.** A stub that verifies as P2 proves the suite, not a provider.

### DEC-S2-10: P-29 signed audit checkpoints and their trust boundary
- **Selected.** `auditCheckpoint` returns an HMAC-signed `{orgId, seq, hash, at}` to be stored **off-host**. `verifyAuditCheckpoints` detects truncation, rollback, modification, missing ranges, invalid signatures and reordering.
- **Trust boundary (must be stated with every claim).** The same key signs the chain and the checkpoints. Someone holding both the storage and the key can forge both. This is detection of storage-only tampering, **not immutability**.
- **Permission (fixed in the final regression).** Creating a checkpoint appends to the audit log, so it is a write: `integration:manage` (SECURITY_ENGINEER, ORG_ADMIN, SUPER_ADMIN). Verification is `audit:read` and is a **GET** (`/v1/audit/checkpoints/verify?checkpoints=<JSON>`, 16 KB cap) so the pinned invariant "AUDITOR routes are GET only" holds. The first draft used `audit:read` for creation; the RBAC matrix test caught it.

### DEC-S2-11: MCP gateway
- **Selected.** `createMcpGateway` on the official `@modelcontextprotocol/sdk`, pinned to **1.32.2**, stdio transport. Tool discovery lists only granted, in-scope tools. Every call runs the full AIF path. Stable ids travel in `_meta` (`aif/requestId`, `aif/idempotencyKey`, `aif/approvalId`).
- **Evidence.** The official SDK client talking to a separate gateway process. **Not** a handcrafted mock client.
- **Not claimed.** Zero-code/drop-in coverage. One client, no LLM agent, no proof that the agent has no other network route. Criterion 14 stays FAIL.

### DEC-S2-12: migration 7 and the migration-6/7 versus R12 question (owner/reviewer decision needed)
- **Selected.** Migration 7 (checksum `67bcef09825219e524023e71073647d1cce6a3b5d1e4fa94cffb9efd9095e89c`) adds `intent_journal.agent_id`, `intent_journal.outcome` with a write-once trigger, `containment_events`, and `org_dlp_policies` with versioning and no-delete triggers.
- **Compatibility.** Forward-only from 7.4 + migration 6. Tested by `migration4.test.ts` and `migration5.test.ts` (an upgraded database keeps its sessions; the pre-upgrade session now needs a contract to make state changes, per DEC-S2-01).
- **Not the R12 design.** Neither completion migration 6 nor 7 is the R12 "migration 6" (binding columns). **Reviewer decision needed:** either accept that Q59 step 3 is re-targeted to the completion schema (migrations 6 and 7), or require the R12 binding-columns design as a future migration 8. Until decided, Q59 step 3 is not met.

### DEC-S2-13: deferred in Session 2 (not implemented)
- **Signing-key rotation and keyring** (criterion 4). Not started. The token, audit and checkpoint keys are still one key.
- **Real LLM agent framework, sandbox and egress proof** (criterion 14).
- **Latency fix for the durable store** (criterion 13).
- **Multi-host Q63 work** and **Q59 steps 1, 4–11**: blocked on the environment (EB-1) and on a named reviewer (EB-3).

### DEC-S2-14: equivalent mutants
- **B01 (token replay check removed in one layer)** and **B03 (spend-limit check removed in one layer)** survive because a second, independent layer in `begin`/`claim` still refuses. They are recorded as **equivalent mutants for the defence as a whole**, not as untested code. A reviewer may prefer a test that disables the other layer; that is noted in the handoff.
