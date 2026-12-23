# Blocker register

Updated 2026-12-23. Continues `completion/aif_blocker_register.json` (2026-12-05), which is kept unchanged. No outside blocker (EB) was closed.

## Outside help is needed

| ID | Needed | Blocks | Who | What is ready |
|---|---|---|---|---|
| EB-1 | At least 3 computers with separate failure causes | Q63, multi-host part of 12 and 13, and revocation of agent credentials across computers | Owner | design: `completion/AIF_Q63_GAP_AND_ARCHITECTURE_REPORT.md`; the credential tests with several processes |
| EB-2 | Test accounts at the payment, email and other providers to support | 10, 14, Q63-e/f/g | Owner | provider classes and the tests they must pass |
| EB-3 | An independent reviewer | every acceptance, Q59 steps 1, 8, 11 | Owner | `completion/AIF_INDEPENDENT_REVIEW_PACKAGE.md`, `VERIFICATION_EVIDENCE.md` |
| EB-4 | An independent security assessor | release | Owner | `THREAT_MODEL.md` |
| EB-5 | Four people in separate administrator roles | insider protection | Owner | roles exist in AIF |
| EB-6, EB-10 | The agent frameworks and platform AIF must cover | 14 | Owner | MCP gateway and HTTP API |
| EB-7 | A witness computer run by somebody else | 15, part of Q63 | Owner | witness prototype in `src/witness/` |
| EB-8 | Keys kept outside the AIF computer | 4 | Owner | separate keys per purpose |
| EB-9 | The real hardware and expected load | 13. More urgent since the credentials halved the throughput (CR-3) | Owner | measuring scripts in `bench/` |
| EB-11 | A Windows computer and a Mac for development and tests | enforced isolation on those systems; until then agents there are refused | Owner | requirements and candidates: `docs/platform/PLATFORMS.md` |
| EB-12 | A Linux computer with an ARM processor | the same proof for arm64 | Owner | the tests run unchanged |
| EB-13 | Somebody else who attacks the agent room and the boundary | AUD-2 and B2 count as repaired only in the author's judgement | Owner, with EB-3/EB-4 | `test/agent-room/`, `test/boundary/`, `audit/2026-12-23-execution-boundary/` |
| EB-14 | A Linux computer with a running systemd | proof that the boundary, rooms and connectors work from that service, and on a second Linux distribution | Owner | `deploy/linux/aif.service`, `docs/platform/BOUNDARY.md` |

## The owner's decision is needed
D-1 to D-4 (three High branches, `chg-dlp-timestamps`) were decided under the owner's mandate of 2026-12-22: see DEC-1211 to DEC-1215.

| ID | Decision | Prepared |
|---|---|---|
| D-5 | Q59 step 3: option A or B. B is recommended. The reviewer decides with the owner | `completion/AIF_Q59_DECISION_PACKAGE.md` |
| D-6 | Q63-f: accept that a late effect cannot be excluded at weaker providers | needs EB-2 |
| D-7 | QR15-8: clean up old environment residue or leave it | not opened, not cleaned |
| D-8 | Second person for releases; recovery targets (24 h of data, 15 min) | `docs/platform/OPERATIONS.md` |
| D-9 | Tests with a phone, a Windows and a Mac computer | `docs/host/VERIFICATION.md` |
| D-10 | Per agent: is what it reads without AIF free of strangers' text? If not said, a person approves its changes | `docs/platform/CREDENTIALS.md` |

## Q59 and Q63
**Q59: UNMET.** Steps 1 and 4 to 8 are not done, 3 waits for D-5, 9 to 11 are blocked.
**Q63: OPEN.** Several engines on one computer are tested. That says nothing about several computers, and nothing here claims it.
