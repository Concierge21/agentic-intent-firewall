# NTF-1 repairs: what was tested, and how

Date: 2026-12-28. Branch `security/2026-12-28-ntf1-remediation`. Written and run by the author of the repairs; not an independent review. Invented data only. No provider, no real webhook address, no production.

**Kinds of test:** *connection* = real servers on this computer; *process* = real processes, also killed ones; *function* = the connection is replaced by a function; *reading* = the source is read, nothing is run.

## 1. R01: delivery (`test/security/notice-delivery.test.ts`)

| What is tried | Expected and seen | Kind |
|---|---|---|
| http to another computer | Refused | connection |
| Certificate: right / unknown / other name / out of date | Accepted / refused / refused / refused, before anything is sent | connection |
| Redirects of every status, chains, hostile places | Not followed, not tried again; the second server hears nothing | connection |
| No address, no handshake, no answer, half an answer | Over in time; "nothing arrived" only when that is certain | connection |
| The boundary's own 20 seconds | Holds | function |
| Permanent refusal / passing trouble | Ends at once / tried again with growing pauses, a fixed number of times | connection |
| Broken answers | Unknown; nothing of them is kept | connection |
| Private, link-local, metadata and mixed addresses | Refused; private ones only on request | function |
| Receiver in a private network | Refused, or reached when allowed | connection, **skipped here: this computer has no such address** |
| A permit for one address | Opens this one only | connection |
| Something that is no notice | Refused by the sender | connection |

## 2. R02: ways around the boundary

`test/security/notice-bypass.test.ts` reads changed copies; `test/security/notice-bypass-run.test.ts` runs them. "Run" also has its control: without the watch the bypass arrives.

| What was put into the program | Found by reading | Run and refused |
|---|---|---|
| RV9: the findings of the internal agents | Yes | Yes |
| RV10: the error text of the backup | Yes | Yes |
| RV11: the approval, with another name for fetch | Yes | Yes |
| RV10 with another name for fetch | Yes | Not run |
| fetch by its name in a text | Yes | Not run |
| by a name put together | Yes | Yes |
| taken out of globalThis | Yes | Not run |
| Reflect.get | Yes | Not run |
| bound | Yes | Not run |
| handed on as a value | Yes | Not run |
| over several lines and with a comment | Yes | Not run |
| node:https | Yes | Not run |
| renamed import | Yes | Yes |
| namespace import | Yes | Not run |
| import() | Yes | Not run |
| import() with a computed name | Yes | Yes |
| process.getBuiltinModule | Yes | Not run |
| process[...] | Yes | Yes |
| require | Yes | Not run |
| Function | Yes | Not run |
| a constructor of a constructor | Yes | Yes |
| eval | Yes | Not run |
| a bare connection | Yes | Yes |
| a name to look up | Yes | Not run |
| a program | Yes | Yes |
| a program, where programs are started anyway | Yes | Not run |
| WebSocket | Yes | Not run |
| a worker thread | Yes | Yes |
| a helper in a new file | Yes | Yes |
| a helper in a new JavaScript file | Yes | Not run |
| a helper in a file that has fetch already | Yes | Not run |
| a package | Yes | Not run |
| compiled code | Yes | Not run |
| the adapter for providers | Yes | Yes |
| an adapter the owner installed | Yes | Not run |
| the checked way out for agents | Yes | Not run |
| a second channel call | Yes | Not run |
| the channel of the options | Yes | Not run |
| the channel of the internal agents, a second time | Yes | Not run |
| the sender, called from elsewhere | Yes | Not run |
| the permit, taken by somebody else | Yes | Not run |
| the guard, switched off for a moment | Yes | Not run |
| another body at a place that is listed | Yes | Not run |
| another address at a place that is listed | Yes | Not run |
| a second import of the network where it is allowed once | Yes | Not run |

45 changes: the 3 missed ones and 42 variations. 13 of them were also run. **For the others only the reading is shown;** whether the watch would refuse them too was not tried.

Also run: the program that is really started (`src/host/main.ts`) with an added connection: refused, and written into its journal. The guard as a program of its own ends with 0 for the source as it is and with 1 for a changed one.

## 3. R03: internal agents (`test/ops/notice-channel.test.ts`)

The channel throws, rejects at once or later, never answers, answers nonsense, answers late or throws strange things. In each case the agent and the others go on, and the journal says delivered, failed or unknown. Also: a real connection that breaks off, closing the program in between, and the limit of 32.

## 4. R04: alerts of the Host Manager (`test/host/alerts.test.ts`)

Missing, broken and hostile alerts; permanent refusal; a receiver that is ill; a stop in the middle; a journal that cannot be written; a full queue; a changed address; a queue of the version before. The record holds only fixed words, a number, a time and an id.

## 5. R05: crash and restart (`test/security/notice-recovery.test.ts`)

| Test | Result |
|---|---|
| killed in the transaction: never called delivered without an answer; the next process finds it and sends the same notice | Passed |
| killed before the first attempt: never called delivered without an answer; the next process finds it and sends the same notice | Passed |
| killed after the claim, before anything is sent: never called delivered without an answer; the next process finds it and sends the same notice | Passed |
| killed while the receiver has it: never called delivered without an answer; the next process finds it and sends the same notice | Passed |
| killed after the answer, before it is written down: never called delivered without an answer; the next process finds it and sends the same notice | Passed |
| killed after everything: never called delivered without an answer; the next process finds it and sends the same notice | Passed |
| a process that is only started, with nobody asking anything, goes on with what the last one left | Passed |
| the receiver was changed, taken away or belongs to another organization: nothing is sent there, and the notice ends with its approval, as what is known | Passed |
| the number of rounds has an end, also when every process is killed; afterwards it is unknown | Passed |
| six processes find the same unfinished notices at once: each notice is sent by one of them | Passed |
| [memory] decided, withdrawn or expired meanwhile: the notice is not sent any more | Passed |
| [memory] an approval still open is announced later, with the bytes from then; a failure after an interrupted round stays unknown | Passed |
| [memory] what is said right away: accepted, delivered, failed and unknown are four different things | Passed |
| [memory] a channel that does not say where it goes: nothing interrupted is sent through it again | Passed |
| [memory] a receiver that hangs: at most 64 requests wait for it, the next ones go on at once, and the other organization does not notice | Passed |
| [memory] closing while a notice is on its way: nothing hangs, nothing new is sent, and it is not called delivered | Passed |
| [sqlite] decided, withdrawn or expired meanwhile: the notice is not sent any more | Passed |
| [sqlite] an approval still open is announced later, with the bytes from then; a failure after an interrupted round stays unknown | Passed |
| [sqlite] what is said right away: accepted, delivered, failed and unknown are four different things | Passed |
| [sqlite] a channel that does not say where it goes: nothing interrupted is sent through it again | Passed |
| [sqlite] a receiver that hangs: at most 64 requests wait for it, the next ones go on at once, and the other organization does not notice | Passed |
| [sqlite] closing while a notice is on its way: nothing hangs, nothing new is sent, and it is not called delivered | Passed |
| changed in the database: what does not fit its keyed hash is not sent, and the database itself refuses to change what a notice is | Passed |
| an older copy of the database is put in place: what it calls unfinished is unknown, and nothing of it is sent | Passed |
| as long as an older copy waits for the owner's decision, nothing is sent from it; afterwards it goes on | Passed |
| old notices that ended are cleared after 30 days, unfinished ones never; both ways of keeping them behave the same | Passed |

## 6. Repeats

The seven files on notices were run 10 times: 10 of 10 runs ended with 0; each time 152 passed, 0 failed, 1 skipped.

## 7. Broken on purpose

Each sabotage changes one protection in a copy. It counts as noticed when a test fails; the unchanged copy has to pass first.

| Set | Noticed | Not noticed |
|---|---|---|
| `ntf1-remediation` | 95 of 95 |  |
| `ntf1` | 62 of 62 |  |
| `notice-exposure` | 18 of 18 |  |
| `authority-and-egress` | 28 of 28 |  |
| `agent-credentials` | 51 of 51 |  |
| `agent-isolation` | 20 of 21 (the log says 21, see below) | AR11-new-privileges |
| `approval-resume` | 16 of 16 |  |
| `approval-step-up` | 16 of 16 |  |
| `audit-attacks` | 30 of 30 |  |
| `audit-exposure` | 23 of 23 |  |
| `audit-findings` | 34 of 34 |  |
| `connector-host` | 21 of 21 |  |
| `contexts` | 14 of 14 |  |
| `default-deny` | 49 of 50 | DD49-suspended-agent-sends |
| `engine-owner` | 10 of 10 |  |
| `execution-boundary` | 38 of 38 |  |
| `host-agents` | 11 of 11 |  |
| `inspection-keys-backup` | 21 of 21 |  |
| `layers` | 8 of 8 |  |
| `operations` | 84 of 84 |  |
| `org-patterns` | 11 of 11 |  |
| `second-factor` | 36 of 36 |  |
| `stored-answers` | 12 of 12 |  |
| `unsent` | 4 of 4 |  |
| `vouching` | 17 of 17 |  |
| `waits` | 6 of 6 |  |
| **All 26** | **735 of 737** | |

**Not noticed, both known since the review and not part of NTF-1:** AR11 and DD49. In both, a second protection does the same and holds.

**AR11 was reported as noticed in this run. That was chance.** Run again four times, it was not noticed. So a test of the agent room (`test/agent-room/agent-room.test.ts`, number 3) failed once without a reason in the code, while the computer was busy. Afterwards it passed 16 of 16 times on unchanged code (8 on this branch, 8 on `5194f58`). **The cause is not known.**

**Noticed only by reading the source, not while running:** C2, C3 and R4 of `ntf1`, and the sabotages S1 to S12 of the guard itself.

**Noticed because the test file did not end, not by a single failed check:** RV3/RV4 (no time limit), AR15, DD47, CH21 (a room that outlives its starter), EO4 and HA9.

`ntf1.json`, `notice-exposure.json` and `authority-and-egress.json` were fitted to the changed code; the versions before are in `verification/mutants/retired/`.

## 8. Scenarios of the review that had not held

| ID | Then | Now |
|---|---|---|
| B-12 mandatory for later code | FAIL | Held for everything that was tried; limits in `NTF1_REMAINING_RISKS.md` |
| C-06 one address for two organizations | PARTIAL | Unchanged |
| C-07 hostile channel reads other data | FAIL | **Unchanged, open** (NTF-ARCH-1) |
| D-06 failing `onNotify` ends the program | FAIL | Held |
| E-01 tries after withdrawal | PARTIAL | Held after a restart; unchanged within a round |
| E-02 stop during delivery | FAIL | Held with SQLite |
| E-04 broken row | PARTIAL | Held |
| E-05 refused alert recorded | FAIL | Held |
| E-06 late answer | PARTIAL | Held: recorded as unknown |
| F-01, F-02 signalling through permitted values | FAIL, PARTIAL | **Unchanged, open** (NTF-R06) |
| G-04 private addresses | PARTIAL | Held |
| G-05 name that changes its address | UNVERIFIED | Held with an invented resolver |
| G-06 real receiver | UNVERIFIED | UNVERIFIED |
| H-01 waiting | PARTIAL | Unchanged: at most 20 seconds |
| H-03 flood by one agent | PARTIAL | At most 64 wait for each organization; no limit for each agent |
| H-04 channel that computes without a pause | FAIL | **Unchanged, open** (NTF-ARCH-1) |
| H-05 slots used up | UNVERIFIED | UNVERIFIED |

The verdict of the review is not changed by this table. It was filled in by the author of the repairs.
