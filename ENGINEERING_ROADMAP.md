# Engineering roadmap

Updated 2026-12-23. Order: what blocks trust first, then the criteria, then features. No dates are promised.

## Done on 2026-12-22
Items 1 to 10 of the previous list are built and merged, except for the parts named below. The owner's mandate of that day replaced the approval per High branch.
On 2026-12-23: an approval can be used after its session ended (`verification/C11-APPROVAL-STEP-UP.md`); a second sign-in factor, required for everyone (`verification/C11-SECOND-FACTOR.md`).

## First: findings of the audit of 2026-12-23
They come before everything below. Details and the full order: `audit/2026-12-23/REPORT.md`, part J.

| # | Work | Closes | Done when (cases of `audit/2026-12-23/lab/run.ts`) |
|---|---|---|---|
| A1 | Connector host: own process, account, password and addresses for each connector; set up by configuration | AUD-1, AUD-8 | **Done 2026-12-23**: B4, B5 held; the shipped server acts. `docs/platform/CONNECTORS.md` |
| A2 | Safe start check and one supported isolated setup for agents | AUD-2 | **Done 2026-12-23**: held there, `audit/2026-12-23-agent-isolation/README.md`. Since the owner's decision of 2026-12-23 refusal is the default, and data to listed hosts is inspected: `audit/2026-12-23-default-deny/README.md`. Open: Windows, Mac and ARM (EB-11, EB-12) |
| A3 | Inspect reads that go outside | AUD-3 | **Done 2026-12-23**: D4, D5 held. `audit/2026-12-23-findings/README.md` |
| A4 | Refuse outbound tools without declared destinations | AUD-5 | **Done 2026-12-23**: E5, E7 held. `audit/2026-12-23-findings/README.md` |
| A5 | Taint and quarantine follow the agent | AUD-4 | **Done 2026-12-23**: P3, Q5 held. `audit/2026-12-23-findings/README.md` |
| A6 | Contracts need an enforceable limit | AUD-6 | **Done 2026-12-23**: I6 held. `audit/2026-12-23-findings/README.md` |
| A7 | Approvals an ordinary MCP agent can finish | AUD-8 | **Done 2026-12-23**: R3b: exactly one refund. `audit/2026-12-23-findings/README.md` |
| A8 | Agents started by the Host Manager, independent, without network | AUD-9 | **Done 2026-12-23**: the crash test still runs Defense. `audit/2026-12-23-findings/README.md` |
| A9 | Short-lived credentials as the only way in; no long-lived bypass | C6, item 7 | **Done 2026-12-23**: `docs/platform/CREDENTIALS.md` |
| A10 | Content AIF does not see; sentences in trusted systems; credentials in pieces; stop during a call | AUD-7, OR-3 | **Done 2026-12-23**: P4, P5, Q6 held; D6 stopped after 3 of 5 pieces. `audit/2026-12-23-short-lived-credentials/README.md` |
| A11 | A boundary around AIF itself | B2 | **Done 2026-12-23 on Linux**: `docs/platform/BOUNDARY.md`. Open: under a running systemd (EB-14), Windows and Mac (EB-11), independent review (EB-13) |
| A12 | No general vouching | P4, D6 in vouched mode | **Done 2026-12-23**: exact calls only, `docs/platform/CREDENTIALS.md` |
| A13 | The Host Manager starts AIF inside the boundary | the simple local start only watches now | Open. No owner needed |
| A14 | More speed: one engine for each organization | criterion 13 | Open. Design: `verification/C13-PARTS-2026-12-23.md` |
| A15 | One intention, one effect: identity contract, history for ever, evidence for unknown outcomes, provider key follows the operation; with the repairs of stored answers and contexts | IDM-1 to IDM-10, CTX-1, CTX-2 | **Done 2026-12-26**, on public `main` with `1b5feb4`, approved by the owner (DEC-1291): `docs/platform/IDEMPOTENCY.md`. Open: IDM-11, IDM-12, CTX-3, a real provider, independent review |
| A16 | Notices without payment or customer data: one boundary for all of them | NTF-1 | **On public `main` since 2026-12-27** (`5194f58`), approved by the owner for development only. Reviewed by a separate AI model: PARTIALLY VERIFIED. `verification/NTF1-WEBHOOK-SECURITY-2026-12-27.md` |
| A17 | Notices: one sender, no unknown connections, crash-safe delivery, records of refused alerts | NTF-R01 to R05 | **Built 2026-12-28** on `security/2026-12-28-ntf1-remediation`; waits for a review by somebody else and for the owner's approval. `NTF1_REMEDIATION_REPORT.md` |
| A18 | Channels in a process of their own; a limit on notices for each agent | NTF-ARCH-1, NTF-R06 | Open. Needed before any custom webhook in production |

## Then, no owner needed
Item 3 is now A1; the agent half of item 5 is A8.

| # | Work | Criterion | Done when |
|---|---|---|---|
| 2 | Passkeys as second factor | 11 | A fake sign-in page gets nothing it can use |
| 3 | Done with A1: adapters in their own process with a network the operating system limits | 9, 5 | A hostile test adapter reaches nothing |
| 4 | **Done 2026-12-23** in part: patterns per organization, credentials in more than 4 pieces (`docs/platform/TOOLS.md`). Open: values cut into number fields (30 to 100% false alarms in the corpus) | 7, 8 | Measured on the existing corpus, false alarms not worse |
| 5 | Done with A8: encrypted recovery points; agents scheduled by the Host Manager | 15 | One restore rehearsed from each |
| 6 | Faster engine. Fewer database reads was tried and brought nothing; continued as A14 | 13 | Every one of 20 runs under 50 ms, then on the target hardware |
| 7 | Done with A9 | 6 | – |

## Waiting for the owner

| Decision or resource | Unblocks |
|---|---|
| Phone test with Tailscale; one Windows and one Mac computer | H-1, H-2 |
| Name a second person for releases | releases, SU-2 |
| Independent reviewer (EB-3) and assessor (EB-4) | Every acceptance, Q59, release |
| Q59 step 3: Option A or B (B is recommended) | Migration 8 |
| Agent frameworks and platform to support (EB-6, EB-10) | Criterion 14 |
| Provider sandboxes (EB-2) | Criteria 10, 14 |
| Key custody (EB-8), witness host (EB-7) | Criteria 4, 15 |
| Target hardware and load (EB-9) | Criterion 13 |
| Three or more hosts (EB-1), four separate administrators (EB-5) | Q63 |
| Confirm recovery targets: 24 h of data, 15 min to restart | Operations |

## Production

Closed until all 15 criteria pass, an outside assessment is done, and the owner authorizes it. Engineering alone cannot get there: at least criteria 4, 10, 13, 14 and 15 need something from the list above.
