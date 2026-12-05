# AIF master project state

**As of the end of completion Session 3 (2026-12-05).** Earlier versions: `state-archive/session1/`, and the Session 2 RC2 archive.

## Standing status
| Item | Status |
|---|---|
| Engineering verdict (same-agent) | **ENGINEERING PARTIALLY COMPLETE — CRITICAL WORK REMAINS** |
| Release decision | **NO-GO** for production |
| Production | not authorized; nothing deployed; no production data; no external side effects; no money spent |
| Criteria (development) | PASS 4 (1, 2, 3, 5), PARTIAL 9, FAIL 2 (13 measured, 14). **Independently accepted: 0** |
| Q59 | **UNMET**. Step 3: PENDING OWNER/INDEPENDENT REVIEWER APPROVAL (recommendation: Option B, R12 as migration 8, not built) |
| Q63 | **OPEN**, BLOCKED (EB-1) |
| Independent verification | none |
| Release candidate | `completion-s3-rc1`, a **development** RC (see `AIF_RELEASE_MANIFEST_SHA256.txt`) |

## Where things are
| Thing | Location |
|---|---|
| Workspace | `/home/claude/aif-completion-a855C7` |
| Repository | `repo/aif`, branch `session3`. Tags: `baseline-7.4`, `completion-s1`, `completion-s2-rc1` (superseded), `completion-s2-rc2`, `completion-s3-rc1` |
| Pristine 7.4 | `baseline/aif` (173-file manifest verified 2026-12-05) |
| State documents | `state/` (canonical); copies in `repo/aif/completion/` |
| Evidence | `evidence/session3/` |
| Scripts | `scripts/s3/` (copies in `repo/aif/completion/s3/`) |
| Agent runtime (criterion 14) | `agent-env/` (venv + Qwen3-0.6B GGUF, not in the archive) |

## Session 3 in one paragraph
- **Work of 2026-12-01** (DEC-S3-01 … 17): keyring and rotation, group commit, split-value DLP, MCP sandbox with a real agent, external witness prototype, egress client, delegation denial, restore key invalidation, notifier, adapter breaker, layer isolation.
- **The 2026-12-05 resume** (DEC-S3-18 … 24):
  - found and fixed 5 failing tests (D-S3-6) and a mutation-harness defect (D-S3-8);
  - measured latency before and after, with a same-day control;
  - identified the multi-process bottleneck and reverted two experiments;
  - expanded mutation to 84 mutants (80 killed);
  - added survivor and provider-claim tests;
  - added a Docker sandbox mode and ran both sandbox modes at the RC code;
  - restored criterion 14 to FAIL as the mandate requires;
  - produced the release candidate.

## Tests at the RC
See `AIF_SECURITY_VERIFICATION_REPORT.md` and `reproducible-build-s3-rc1-clean-clone.log`.

## Remaining work
`AIF_SESSION_HANDOFF_S3.md`.
