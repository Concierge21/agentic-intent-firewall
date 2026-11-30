# AIF open risks and external blockers

## External blockers (need something this environment cannot provide)

| ID | Blocker | Blocks | What exactly is needed |
|---|---|---|---|
| EB-1 | **A multi-host test environment** (at least 3 hosts in separate failure domains), with power or hypervisor fencing, hardware watchdogs, and DCS and REA members | Q63 entirely; FR-1 to FR-15 and FR-18 to FR-33; measuring L, δ, W, B, G, D_max, K, T_ckp | owner authorization **QR15-5** and infrastructure. This workspace is one VM: 2 CPUs, 7 GB RAM; Docker is installed but no daemon was used. Containers on one host cannot give independent failure domains or real fencing, so they could at most support a *rehearsal*, not Q63 evidence |
| EB-2 | **Provider sandboxes** for every provider and operation the owner wants supported | any P1 or P2 classification; criterion 14 (a real integration); FR-25 to FR-28 with real semantics | the owner names the providers and supplies **sandbox** credentials (none exists; none will be created by the agent) |
| EB-3 | **An independent reviewer** (Q67) | Q59 steps 1, 8 and 11; every PASS before release | an owner appointment |
| EB-4 | **An independent security assessor** (QR-NEW-5) | release; Phase 6 | an owner appointment |
| EB-5 | **Four separated administrative roles** (QR-NEW-4) | G-HA's insider protections | staffing |
| EB-6 | **An MCP-capable agent framework and a sandboxed tool** (criterion 14; owner dependency O-2) | criterion 14 | a choice of framework; local open-source frameworks may be usable in Session 2 without external accounts |

## Open risks (engineering)

| ID | Risk | Severity | Status |
|---|---|---|---|
| OR-1 | Intent contracts and `requestId` are **optional**. Callers that omit them get 7.4 behaviour for criterion 2 and for logical-request deduplication | high | DEC-S2-PENDING-01, -02 |
| OR-2 | The EIJ is not restore-safe (same database) | high | needs an independent journal (EB-1) |
| OR-3 | Late provider effects after a kill switch or suspension cannot be prevented without P1 providers | high | inherent; documented |
| OR-4 | Taint-by-default makes sessions approval-heavy until owners label tool outputs | medium (usability) | accepted; documented |
| OR-5 | Detection widened (normalization, decoding, 6 languages) but remains pattern-based | medium | taint is the boundary |
| OR-6 | Latency impact of normalization, decoding and redaction is **unmeasured** | medium | criterion 13 is UNVERIFIED |
| OR-7 | No mutation tests yet for the Session 1 controls | high (test strength) | Session 2 |
| OR-8 | All evidence is same-agent | high | EB-3, EB-4 |
| OR-9 | Expiry is not enforced on the HTTP agent-identity path (`agentFor`) | medium | Session 2 |
| OR-10 | Migration 6 re-targets Q59 step 3 (DEC-S1-15) | medium (process) | reviewer acceptance needed |

## Historical environment residue (unchanged; not touched in Session 1)

Account backup files (one extra locked disposable-user line each), R15 prototype keys and password files, G attempt-2 logs containing a disposable password, and the root-only scan script containing personal data. **Cleanup has not been authorized and was not performed** (QR15-8). Paths are listed in the R17 external review §10.
