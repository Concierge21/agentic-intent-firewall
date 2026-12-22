# Engineering roadmap

Written 2026-12-23. Order: what blocks trust first, then the criteria, then features. No dates are promised.

## Now, no owner needed

| # | Work | Criterion | Class | Done when |
|---|---|---|---|---|
| 1 | Repair the 7.3 and 7.4 browser scripts (T-1) without dropping a check | 11 | Medium | Both pass on a clean clone; the cause is written down |
| 2 | Test for X18; criteria lock (P-2) | 4 | Low | The mutation is noticed; a changed criteria file fails a test |
| 3 | Single-writer process for storage, then measure 4 processes × 8 | 13 | High | p99 under 50 ms here, with all recovery and rollback tests passing. Final acceptance needs EB-9 |
| 4 | Step-up sign-in for approvers; resume of approvals after a session ends | 11 | High | Negative and sabotage tests |
| 5 | Short-lived agent credentials | 6 | High | A stolen key stops working by itself |
| 6 | Rotation for approval and admin-token keys | 4 | High | Same crash tests as the existing keyring |
| 7 | Known split-value gaps; pattern types per organization | 7, 8 | High | Measured on the existing corpus, false alarms not worse |
| 8 | Mandatory egress client; storage destinations | 9 | High | An adapter cannot bypass it |
| 9 | Explicit tool kinds; limits per tool and risk class | 10, 12 | High | Names no longer decide |
| 10 | Scheduled backups; encryption at rest | 15 | High | Restore rehearsed |

**High** items are built and tested completely, then wait for approval before merging.

## Waiting for the owner

| Decision or resource | Unblocks |
|---|---|
| Phone test with Tailscale; one Windows and one Mac computer | H-1, H-2 |
| Approve or reject `chg-dlp-timestamps`; name a second person for releases | P-1 |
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
