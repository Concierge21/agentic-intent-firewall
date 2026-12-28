# AIF project state

As of 2026-12-23, after the completion work on `work/2026-12-completion`. This continues `completion/AIF_MASTER_PROJECT_STATE.md`, which ends at Session 3 and is kept unchanged.

| Item | State |
|---|---|
| Newest release candidate | `host-runtime-v1-rc1` |
| Newest checkpoint | `completion-checkpoint-2026-12-23f`: AIF's engine runs behind a boundary, also against its own account; vouching covers exact calls only. Earlier ones stay: `completion-checkpoint-2026-12-23e`, `completion-checkpoint-2026-12-23d`, `completion-checkpoint-2026-12-23c`, `completion-checkpoint-2026-12-23b`, `completion-checkpoint-2026-12-23`, `completion-checkpoint-2026-12-22b`, `completion-checkpoint-2026-12-22`, `migration-checkpoint-2026-12-23` |
| Work since then | Branch `work/2026-12-completion`: the three High branches are merged (the originals are kept), 11 findings closed and 3 in part. No new release candidate |
| Criteria (development) | PASS 2 (3, 5), PARTIAL 11, FAIL 2 (13, 14). The audit of 2026-12-23 lowered 1 and 2 |
| Functional audit | 2026-12-23, by the author: 60 attempts, 46 held, 14 did not. `audit/2026-12-23/REPORT.md`. With the connector host: 47 and 13. With the findings repaired: 55 and 5, `audit/2026-12-23-findings/README.md`. With short-lived credentials: **55 held, 1 got through (B2), and 4 legitimate changes wait for approval**; where the owner vouches for outside content, 57 held and 3 got through. With the boundary and exact vouching: default 55, 1 (B2) and 4 waiting; with exact calls written down **59 held, 1 got through (B2)**. The lab runs AIF without the boundary; inside it the same attack is held. `audit/2026-12-23-execution-boundary/README.md` |
| Agent credentials | **Short-lived, the only way in** (owner's decision 2026-12-23): 5 minutes, bound to agent, session, place, tools and policy, every request signed. Old keys act nowhere. `docs/platform/CREDENTIALS.md` |
| Boundary around the engine | **Linux only, needs root to start.** Without it no agent is accepted. Tested with real accounts and processes on one computer; never under a running systemd, never by somebody else. The Host Manager's simple start has none and only watches. `docs/platform/BOUNDARY.md` |
| Stabilization, 2026-12-25 | Branch `stabilize/0.1.0`: **tests, documents and measurements only, `src/` unchanged**. The two tests that failed on GitHub no longer guess the time: `verification/TEST-TIMING-2026-12-25.md`. On `main` since 2026-12-25, approved by the owner. The engine repairs followed on 2026-12-26 (next row). Evidence and gate: `verification/RELEASE-EVIDENCE-2026-12-25.md`. No release, no tag |
| Payments asked for twice | **On public `main` since 2026-12-26, commit `1b5feb4`**, approved by the owner as development, not for production (DEC-1291). Prepared on branch `candidate/2026-12-26-payments`. It contains the three repairs of 2026-12-25 (payments, stored answers, contexts) after the owner's corrections: identity contract or no payment, history for ever, evidence for unknown outcomes. IDM-1 to IDM-10, CTX-1 and CTX-2 are repaired; **IDM-11, IDM-12, CTX-3 and ORG-1 are open** (`SECURITY_FINDINGS.md`). Never tried with a real provider, not independently reviewed. `docs/platform/IDEMPOTENCY.md`, evidence `verification/PAYMENTS-2026-12-26.md` |
| Speed | Since the payment repairs one payment takes 7.6 instead of 5.3 ms and the mixed load gets about 15 % slower (`verification/PAYMENTS-2026-12-26.md`). Measured again 2026-12-25: 12 ms alone, 45 ms at 8, **91 ms at 32**, 133 to 174 ms with four processes on one file: `verification/C13-2026-12-25.md`. On 2026-12-23, 99 of 100 calls: about 14 ms alone, 36 to 41 ms at 8 at once, **100 ms at 32 at once**. Criterion 13 stays FAIL. `verification/C13-PARTS-2026-12-23.md` |
| Notices (NTF-1) | **PARTIAL.** A notice holds no payment or customer data; on public `main` since 2026-12-27 (`5194f58`), for development only. Reviewed by a separate AI model (**PARTIALLY VERIFIED**), by no human. The five findings R01 to R05 are worked on in branch `security/2026-12-28-ntf1-remediation`, **not on `main` and not reviewed**: `NTF1_REMEDIATION_REPORT.md`. R06 and ARCH-1 stay open. No custom webhook in production; `onDeviation` stays `BLOCK` |
| Agent isolation | **Required, by default** (owner's decision 2026-12-23). Agents act only from an agent room AIF examined, on Linux, and only while AIF itself is inside its boundary; elsewhere they are refused. Data to listed hosts is inspected. `docs/platform/PLATFORMS.md`, `audit/2026-12-23-default-deny/README.md` |
| Connectors | By configuration, each isolated (Linux). Only tried with simulated providers |
| Tools, contracts, sessions | What the owner does not say is refused: `docs/platform/TOOLS.md`, also for moving an existing installation |
| Internal agents | Started once a day by the Host Manager, on Linux, without network. Defense does not read proposed changes |
| Independently accepted | 0 of 15 |
| Production | NO-GO. Nothing is deployed, no money spent, no production data used |
| Q59 / Q63 | Unmet, owner decision pending / open, needs several hosts |

## History

| Tag | What | Complete suite |
|---|---|---|
| `baseline-7.4` | Batch 7.4. **Use the 7.4 zip for tests**: this tag lacks two fixture databases with their anchors | 355 (from the zip) |
| `completion-s1` | Session 1. Same gap | 375 (historical, not repeated on 2026-12-23) |
| `completion-s2-rc1` | Replaced by RC2: could not be rebuilt cleanly | 392 of 402 (historical) |
| `completion-s2-rc2` | Session 2 | 402 |
| `completion-s3-rc1` | Session 3 | 466 |
| `platform-v1-rc1` | Internal agents, change pipeline, attack lab | 510 |
| `host-runtime-v1-rc1` | Local start, Host Manager, optional remote access | 550 |

## Where things are written down

| Question | File |
|---|---|
| What is proven, and how to repeat it | `VERIFICATION_EVIDENCE.md` |
| What blocks us | `BLOCKER_REGISTER.md` |
| Why something was decided | `DECISION_LOG.md` |
| Threats and what remains | `THREAT_MODEL.md` |
| What to do after a failure | `RECOVERY.md` |
| What a release needs | `RELEASE_CHECKLIST.md` |
| The five internal agents | `docs/platform/AGENT_MANDATE_MAP.md` |
| Ways to run it: this computer, private remote, public | `docs/host/README.md` |
| Customers and prices (assumptions, not facts) | `docs/platform/COMMERCIAL.md` |

## Built, and how far it is proven

- **Tested here:** enforcement engine, storage, recovery, keys, dashboard, internal agents, host runtime on Linux.
- **Tested only with stand-ins:** remote access, outside providers.
- **Never tested:** Windows, Mac, a real tunnel, a separate device, several hosts, a real payment or email provider, real users.

## Waiting for the owner
See `ENGINEERING_ROADMAP.md`. The proposal `chg-dlp-timestamps` is applied.
