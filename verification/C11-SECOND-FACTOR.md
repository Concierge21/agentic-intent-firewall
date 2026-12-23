# C11: second factor for sign-in and approvals

Date 2026-12-23. Branch `work/2026-12-completion`. Class **High** (sign-in, HTTP, database migration 9). Asked for by the owner.
Criterion 11 stays **PARTIAL**: a real notification channel and an independent review are missing.

## Problem
Whoever had both an approver's token and the password could approve.

## Change
- Each account can switch on codes from an authenticator app (TOTP, RFC 6238: 6 digits, 30 seconds). No new dependency.
- The code is then needed to sign in, to approve, for every action that needs `confirmPassword`, and to change the password. API tokens are no exception.
- A code works **once**, also with several processes on one database. An older code never works after a newer one.
- Ten recovery codes, each usable once, are shown a single time.
- At sign-in a missing or wrong code gets the same answer as a wrong password. Only the audit log says that the password was right.
- Guessing codes uses the same attempt limit as guessing passwords (5 in 15 minutes).
- Setting up needs the password (and a current code when replacing), takes effect only after a first correct code, and ends the account's other sign-ins.
- The database holds the key encrypted and the recovery codes as hashes. If the signing key changes, codes are refused, never skipped.

| How | |
|---|---|
| Dashboard | Account menu, "Second factor" |
| API | `POST /v1/auth/second-factor/start`, `/confirm`, `/remove`. Then `code` at sign-in, approval and password change, `confirmCode` next to `confirmPassword` |
| Lost phone, codes at hand | A recovery code in place of the code |
| Lost phone and codes | Another administrator: `POST /v1/admin/users/:userId/second-factor/reset`. Or on the server: `src/cli.ts reset-second-factor`, Host Manager: `reset-second-factor` |
| Make it optional again | Server: `AIF_REQUIRE_SECOND_FACTOR=0`, Host Manager: `"requireSecondFactor": false` in `host/config.json`, library: `requireSecondFactor: false`. The server then warns at every start |

## Required for everyone (the owner's decision, 2026-12-23)
- This is the default everywhere: server, Host Manager and library. It needs no setting.
- An account without a second factor can sign in, look, reject and set one up. It cannot approve, change its rights upwards or do anything else that
  needs `confirmPassword`: 403 `SECOND_FACTOR_NOT_SET_UP`. The dashboard opens the setup page right after sign-in.
- It cannot be turned off, only replaced, while it is required.
- **This breaks existing use:** after an update nobody can approve until they have set it up, and a script that sent only a password has to send a code.
- The synthetic demonstration (`dashboard/dev/demo-backend.ts`) and tests about other subjects opt out by name.

## What it does not do
- While an account has none, a thief with token and password can set one up first. So everybody should do it right after the update.
- A fake sign-in page can pass a fresh code on. Only passkeys prevent that.
- An administrator can reset another person's password and second factor, or create an approver, and then approve (SU-2). This is audited, not prevented.
- Somebody who controls the AIF host has the keys and the database.
- Two actions within the same 30 seconds need two codes: wait for the next one.
- Restoring a backup brings back the second factors as they were at that time.
- The clocks of phone and server may differ by about 30 seconds, not more.
- The dashboard shows the key as text and as a link, not as a QR code. It has no button to reset somebody else's.

## Evidence
- `test/http/second-factor.test.ts` (25, on memory and SQLite, with the RFC's own test values), `dashboard/test/proxy-second-factor.test.ts`, (1), `test/host/second-factor.test.ts` (3), `dashboard/test/unit-7.4.test.ts` (extended).
- `verification/mutants/second-factor.json`: 36 deliberate breaks, all noticed in the end. SF22 survived first and led to one more check.
- `dashboard/test/e2e-second-factor.cjs`: 23 checks in a real browser, desktop and phone size.
- Pinned lists changed on purpose: migration ids (9 added, **8 stays reserved for Q59**), routes that need a password, the self-service routes. No assertion was removed or loosened.

    node --no-warnings --test test/http/second-factor.test.ts
    python3 verification/mutate.py verification/mutants/second-factor.json --jobs 3
    node dashboard/test/e2e-second-factor.cjs <folder for pictures>
