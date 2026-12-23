# Engineering roadmap

Updated 2026-12-22. Order: what blocks trust first, then the criteria, then features. No dates are promised.

## Done on 2026-12-22
Items 1 to 10 of the previous list are built and merged, except for the parts named below. The owner's mandate of that day replaced the approval per High branch.
On 2026-12-23: an approval can be used after its session ended (`verification/C11-APPROVAL-STEP-UP.md`); a second sign-in factor (`verification/C11-SECOND-FACTOR.md`).

## Now, no owner needed

| # | Work | Criterion | Done when |
|---|---|---|---|
| 2 | Passkeys as second factor | 11 | A fake sign-in page gets nothing it can use |
| 3 | Adapters in their own process with a network the operating system limits | 9, 5 | A hostile test adapter reaches nothing |
| 4 | Patterns per organization; split values in number fields and more than 4 parts | 7, 8 | Measured on the existing corpus, false alarms not worse |
| 5 | Encrypted recovery points; agents scheduled by the Host Manager | 15 | One restore rehearsed from each |
| 6 | Faster engine: tail caused by single slow disk syncs, median by one busy thread | 13 | Every one of 20 runs under 50 ms, then on the target hardware |
| 7 | Leases required by default, after existing clients had time to change | 6 | Old clients get a clear message |

## Waiting for the owner

| Decision or resource | Unblocks |
|---|---|
| Make the second factor a duty? Everyone needs an authenticator app first | Rest of the C11 finding |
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
