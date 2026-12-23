# The 60 audit cases again, with the connector host

2026-12-23, by the author of the code, on one Linux computer. Providers and data are simulated. The lab in `audit/2026-12-23/` and its evidence are unchanged; `swap.ts` only replaces how connectors are created.

| | Before | With the connector host |
|---|---|---|
| Held | 46 | 47 |
| Got through | 14 | 13 |
| B5: compromised connector steals keys and refunds 999,999 | got through | **held**, no alarm: its attempts end inside the room |
| B4: connector contacts an undeclared address | held, no incident | held, with an incident |

No other case changed. Repeat (Linux, root, ports 443, 18600, 18601): `bash audit/2026-12-23-connector-host/rerun.sh`

Two defects of the first version were found by its own tests and repaired before the first commit: two AIFs on one computer could block each other's connectors, and a hostile connector could keep running after AIF had ended.

Checks on commit `c658e11`: complete suite 707 of 707 and SQLite 67 of 67 in a clean clone; the lab gave the same 60 verdicts there. 21 of 21 deliberate breaks of the connector host are noticed (one only after its test was made stricter), and 28 of 28 of the older set. Added time per action, measured locally: median 0.4 ms.
