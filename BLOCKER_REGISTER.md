# Blocker register

2026-12-22. Continues `completion/aif_blocker_register.json` (2026-12-05), which is kept unchanged. Nothing in this list was closed.

## Outside help is needed

| ID | Needed | Blocks | Who | What is ready |
|---|---|---|---|---|
| EB-1 | At least 3 computers with separate failure causes | Q63, multi-host part of 12 and 13 | Owner | design: `completion/AIF_Q63_GAP_AND_ARCHITECTURE_REPORT.md` |
| EB-2 | Test accounts at the payment, email and other providers to support | 10, 14, Q63-e/f/g | Owner | provider classes and the tests they must pass |
| EB-3 | An independent reviewer | every acceptance, Q59 steps 1, 8, 11 | Owner | `completion/AIF_INDEPENDENT_REVIEW_PACKAGE.md`, `VERIFICATION_EVIDENCE.md` |
| EB-4 | An independent security assessor | release | Owner | `THREAT_MODEL.md` |
| EB-5 | Four people in separate administrator roles | insider protection | Owner | roles exist in AIF |
| EB-6, EB-10 | The agent frameworks and platform AIF must cover | 14 | Owner | MCP gateway and HTTP API |
| EB-7 | A witness computer run by somebody else | 15, part of Q63 | Owner | witness prototype in `src/witness/` |
| EB-8 | Keys kept outside the AIF computer | 4 | Owner | separate keys per purpose |
| EB-9 | The real hardware and expected load | 13 | Owner | measuring scripts in `bench/` |

## The owner's decision is needed

| ID | Decision | Prepared |
|---|---|---|
| D-1 | Approve or reject `high/c11-step-up` | `verification/C11-APPROVAL-STEP-UP.md` on that branch |
| D-2 | Approve or reject `high/c6-agent-leases`, and whether leases become required | `verification/C6-AGENT-LEASES.md` on that branch |
| D-3 | Approve or reject `high/c13-engine-owner` | `verification/C13-ENGINE-OWNER.md` on that branch |
| D-4 | `chg-dlp-timestamps` (P-1) | `proposals/` |
| D-5 | Q59 step 3: option A or B. B is recommended. The reviewer decides with the owner | `completion/AIF_Q59_DECISION_PACKAGE.md` |
| D-6 | Q63-f: accept that a late effect cannot be excluded at weaker providers | needs EB-2 |
| D-7 | QR15-8: clean up old environment residue or leave it | not opened, not cleaned |
| D-8 | Second person for releases; recovery targets (24 h of data, 15 min) | `docs/platform/OPERATIONS.md` |
| D-9 | Tests with a phone, a Windows and a Mac computer | `docs/host/VERIFICATION.md` |

## Q59 and Q63
**Q59: UNMET.** Steps 1 and 4 to 8 are not done, 3 waits for D-5, 9 to 11 are blocked.
**Q63: OPEN.** Several engines on one computer are tested. That says nothing about several computers, and nothing here claims it.
