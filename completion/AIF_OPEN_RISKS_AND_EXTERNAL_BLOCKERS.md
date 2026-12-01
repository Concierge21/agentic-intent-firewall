# AIF open risks and external blockers

## External blockers (need something this environment cannot provide)

| ID | Blocker | Blocks | What exactly is needed |
|---|---|---|---|
| EB-1 | **A multi-host test environment** (at least 3 hosts in separate failure domains), with power or hypervisor fencing, hardware watchdogs, and DCS and REA members | Q63 entirely; FR-1 to FR-15 and FR-18 to FR-33; measuring L, δ, W, B, G, D_max, K, T_ckp | owner authorization **QR15-5** and infrastructure. This workspace is one VM: 2 CPUs, 7 GB RAM; Docker is installed but no daemon was used. Containers on one host cannot give independent failure domains or real fencing, so they could at most support a *rehearsal*, not Q63 evidence |
| EB-2 | **Provider sandboxes** for every provider and operation the owner wants supported | any P1 or P2 classification; criterion 14 (a real integration); FR-25 to FR-28 with real semantics | the owner names the providers and supplies **sandbox** credentials (none exists; none will be created by the agent) |
| EB-3 | **An independent reviewer** (Q67) | Q59 steps 1, 8 and 11; every PASS before release | an owner appointment |
| EB-4 | **An independent security assessor** (QR-NEW-5) | release; Phase 6 | an owner appointment |
| EB-5 | **Four separated administrative roles** (QR-NEW-4) | G-HA's insider protections | staffing |
| EB-6 | **An MCP-capable agent framework and a sandboxed tool** (criterion 14; owner dependency O-2) | criterion 14 | a choice of framework. Session 2 built and tested the MCP gateway with the official SDK client only; no LLM agent framework was run (none installed offline without accounts). Still open for Session 3 |

## Open risks (engineering)

| ID | Risk | Severity | Status |
|---|---|---|---|
| OR-1 | ~~Intent contracts and `requestId` optional~~ | — | **CLOSED in Session 2** (DEC-S2-01): mandatory by default; an operator opt-out exists and must be disclosed |
| OR-2 | The EIJ is not restore-safe (same database) | high | needs an independent journal (EB-1) |
| OR-3 | Late provider effects after a kill switch or suspension cannot be prevented without P1 providers | high | inherent; documented |
| OR-4 | Taint-by-default makes sessions approval-heavy until owners label tool outputs | medium (usability) | accepted; documented |
| OR-5 | Detection widened (normalization, decoding, 6 languages) but remains pattern-based | medium | taint is the boundary |
| OR-6 | Latency of the durable store under concurrency **fails** the 50 ms target (SQLite p99 61.6 ms at c=8; about 1 s with 4 processes) | high | criterion 13 FAIL (measured); Session 3 |
| OR-7 | ~~No mutation tests for the Session 1 controls~~ | — | Session 1: 16/16 killed; Session 2: see evidence index. B01/B03 equivalent (DEC-S2-14) |
| OR-8 | All evidence is same-agent | high | EB-3, EB-4 |
| OR-9 | ~~Expiry not enforced on `agentFor`~~ | — | **CLOSED in Session 2** (DEC-S2-05) |
| OR-10 | Migrations 6 and 7 are the completion schema, not R12's migration 6 (DEC-S1-15, DEC-S2-12) | medium (process) | reviewer decision needed |

| OR-11 | **No signing-key rotation**; one key signs tokens, audit chain and checkpoints | high | Session 3 (DEC-S2-13) |
| OR-12 | Audit checkpoints share the chain key: not immutable against an administrator holding storage and key | medium | documented trust boundary (DEC-S2-10); needs an external anchor |
| OR-13 | Stored-outcome replay depends on the journal; not restore-safe | medium | DEC-S2-03; same root as OR-2 |
| OR-14 | DLP does not reassemble values split across fields | medium | pinned by test; Session 3 |
| OR-15 | Name-based classification floors can be evaded by naming | low | administrator review remains the control (DEC-S2-06) |
| OR-16 | MCP gateway exercised with one client and no LLM agent | high (for criterion 14) | criterion 14 FAIL |

## Historical environment residue (unchanged; not touched in Session 1)

Account backup files (one extra locked disposable-user line each), R15 prototype keys and password files, G attempt-2 logs containing a disposable password, and the root-only scan script containing personal data. **Cleanup has not been authorized and was not performed** in Session 1 or Session 2 (QR15-8). Paths are listed in the R17 external review §10.
