# Security findings

Collected 2026-12-23 from the Session 1-3, platform and host runtime reports, plus the migration check. All found by the author of the code; no outside assessment has been done. Older detail: `completion/AIF_OPEN_RISKS_AND_EXTERNAL_BLOCKERS.md`, `completion/aif_blocker_register.json` (the register is newer where they differ).

## Open

| ID | Finding | Severity | Next step |
|---|---|---|---|
| OR-8 | All evidence comes from the author. Independently accepted: 0 of 15 | High | Owner appoints a reviewer (EB-3) and an assessor (EB-4) |
| EB-8 | Keys live on the AIF host. Whoever controls the host controls them | High | Key custody elsewhere. Approval and admin-token keys still come from one root key that cannot be rotated |
| EB-7 | The checkpoint witness runs on the same host, so it does not prove immutability | High | Separate host and authority |
| OR-2, OR-13 | Execution journal and stored outcomes are in the same database: not safe across a restore | High | Independent journal. A restore currently locks everything down |
| OR-3 | An outside effect already under way cannot be recalled by the kill switch | High | Inherent without provider support |
| C6 | Agent keys last 90 days; a stolen key looks like its owner | High | Short-lived credentials |
| C11 | No second sign-in factor; approvers are not asked again before approving | High | Step-up sign-in |
| C7, C8 | Data split across fields can still pass: reordered, interleaved, more than 4 parts, whole numbers, escaped | Medium | Extend the detector; the taint boundary does not depend on it |
| P-1 | About 10% of 13-digit timestamps are read as card numbers and block harmless data | Medium | Fix is ready in `proposals/chg-dlp-timestamps.patch`, **waiting for approval** |
| C9 | Outbound checks cover only adapters that use the egress client | Medium | Make it mandatory |
| C10, OR-15 | Dangerous tools are partly recognised by name | Medium | Explicit tool kinds |
| H-1 | Host runtime never run on Windows or Mac | Medium | Test on real computers |
| H-2 | Remote access never tested with a real tunnel or a separate device | Medium | `docs/host/VERIFICATION.md`, 15 minutes |
| H-3 | Cloudflare could read traffic in its two modes | Medium | Prefer Tailscale; stated on the screen |
| H-4 | No automatic backup; no encryption of the database at rest | Medium | Build both |
| T-1 | Browser scripts for dashboard 7.3 and 7.4 fail: their demonstration agent is suspended too early. Same on `platform-v1-rc1` | Medium | Find the cause, repair the setup, keep every check |
| QR15-8 | Old environment residue may hold disposable passwords and personal data | Medium | Owner decides. Do not open or clean without that |
| X18 | One mutation (key rotation between check and start) has no test that notices it | Low | Write the test |
| P-2 | `src/ops/changes.ts` protects `docs/platform/criteria-lock.json`, which does not exist | Low | Create the lock and check it in a test |

## Closed by the migration check

| ID | Finding | Fix |
|---|---|---|
| M-1 | `.gitignore` in the Git repository did not exclude `.env`, `*.key`, `*.pem`. The 7.4 release did; the lines were lost when the Git baseline was made. Nothing had been committed: all 507 stored file versions were scanned | Lines restored, tunnel tokens and the AIF home folder added |

## Fixed earlier (kept for the record)

D-S2-7 fixture databases missing from Git (first repaired in RC2), D-S3-1 to D-S3-8, and the four host runtime bugs in `docs/host/VERIFICATION.md`. Details are in the session reports.
