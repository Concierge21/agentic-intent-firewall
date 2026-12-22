# C11: password check for approvals

Date 2026-12-22. Branch `high/c11-step-up`. Class **High** (HTTP, engine). **Merged on 2026-12-22 under the owner's mandate.**
Criterion 11 stays **PARTIAL**.

## Problem
Whoever held an approver's session token or API token could approve held operations. An API token can live up to 90 days.

## Change
- `POST /v1/approvals/:id/decision` with `APPROVED` now needs `password`: the password of the account that owns the token.
- `REJECTED` needs no password, because it only makes things stricter.
- The check uses the same attempt limits as sign-in, so it gives an attacker no extra guesses. A correct password uses up no attempt.
- The account and the token are read again inside the transaction that decides. A disable, password change or revocation that happens during the check wins.
- Refusals are 403 `STEP_UP_REQUIRED` and 403 `STEP_UP_FAILED`, or 429 and 503. They are recorded as `approval.decision_refused` (a 503 is not).
- The dashboard asks for the password in the confirmation, sends it once and then forgets it.

## This breaks existing clients
A script that approves with an API token alone stops working. An account that never had a password cannot approve over HTTP.
Code that calls `Firewall.decideApproval` inside the AIF process is not affected: that caller is already trusted.

## What it does not do
- It is not a second factor. Someone who has both the token and the password can still approve.
- It does not protect against a compromised browser or a compromised AIF host.
- Five wrong passwords lock the account for up to 15 minutes, as with sign-in. A token thief can cause that lock.
- Resuming an approval after the agent's session has ended is still open.

## Evidence
- `test/http/approval-step-up.test.ts`: 4 tests on each of memory and SQLite.
- `verification/mutants/approval-step-up.json`: 16 deliberate breaks, all noticed. SU14 first survived, because the audit log already hides
  a field called `password`; it was changed to use another field name and was then noticed.
- Browser script 7.4: 47 checks (45 before, 2 new). Script-injection script 7.4: 6 of 6.

Existing tests that approve over HTTP now send the password. No assertion was removed or loosened. Three test settings changed:
the two race tests that send many simultaneous password checks use a higher attempt limit, and one of them a longer password queue,
because they test the decision and not the sign-in limits.

    node --no-warnings --test test/http/approval-step-up.test.ts
    python3 verification/mutate.py verification/mutants/approval-step-up.json --jobs 3

## Added after the merge review (SU-1)
The password check alone could be avoided: a stolen administrator token could create an approver, or give one a new password, and approve as
that person. These actions now also need the caller's password, as `confirmPassword` in the body: create a user, reset a password, register a
tool, create or reinstate an agent, rotate its key, change the data-loss or access policy, switch the kill switch **off**, settle an execution.
Actions that only make AIF stricter do not. **Scripts that hold only an API token can no longer do the actions above.**

Tests: `test/http/authority-step-up.test.ts`. Sabotage: `verification/mutants/authority-and-egress.json`.
Not solved: an administrator who uses their own password can still do both steps (SU-2).
