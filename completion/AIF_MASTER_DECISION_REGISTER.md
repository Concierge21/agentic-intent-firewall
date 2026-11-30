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
