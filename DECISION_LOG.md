# Decision log

Continues `completion/AIF_MASTER_DECISION_REGISTER.md` (Sessions 1 to 3), which is kept unchanged. "Proposed" means the owner has not approved it.

| ID | Date | Decision | Why | State |
|---|---|---|---|---|
| DEC-1201 | 2026-12-22 | Repair the 7.3 and 7.4 browser scripts by giving the demonstration backend contracts, request ids, trusted domains and at most 2 hung payments | The demonstration broke rules added in Sessions 1 and 2, so its agents were suspended. No check was removed | Done |
| DEC-1202 | 2026-12-22 | Lock both binding criteria files and the 15 names with a test | P-2: the protected lock file did not exist | Done |
| DEC-1203 | 2026-12-22 | One process owns the engine; the others send requests to it | Four engines on one database wait for each other. A client never repeats a request; a lost answer is UNKNOWN | Proposed |
| DEC-1204 | 2026-12-22 | Approving needs the account's password every time; rejecting does not | A stolen token could approve. No reusable proof is stored, so there is nothing new to steal | Proposed |
| DEC-1205 | 2026-12-22 | Refused password checks answer 403, not 401 | The dashboard treats 401 as an ended session | Proposed |
| DEC-1206 | 2026-12-22 | Leases are signed, bound to one session and need no new table | Rotating, suspending or revoking the agent already ends them | Proposed |
| DEC-1207 | 2026-12-22 | Leases are optional until the owner requires them | Requiring them at once would stop every existing client | Proposed |
| DEC-1208 | 2026-12-22 | Leave the time-sensitive password-worker test as it is, and record it (T-2) | It fails only on an overloaded computer, and the product then refuses, as it should | Done |
| DEC-1209 | 2026-12-22 | Criterion 13 stays FAIL, although most runs were under 50 ms | One of eight runs was 71 ms, cause unknown, and the target hardware is not defined | Done |
| DEC-1210 | 2026-12-22 | No release tag before the owner decides on D-1 to D-3 | A release candidate should hold one reviewed set of changes | Done |
