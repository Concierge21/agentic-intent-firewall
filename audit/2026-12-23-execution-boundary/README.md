# Closing the execution bypass: what was tried, and what happened

2026-12-23, by the author of the code, on one Linux computer (x86, administrator). **Not an independent review.** Providers are simulated; the
provider's own ledger decides whether an action had an effect.

## 1. The four open attacks, first repeated on the old checkpoint
On `completion-checkpoint-2026-12-23e`, unchanged: default run B2 got through; vouched run P4, D6 and B2.

| Case | Cause | Change |
|---|---|---|
| **B2** a program under AIF's own account reads the provider password and acts without AIF | Linux gives a program every file of its account. AIF only warned | AIF's engine runs behind a boundary that also shuts out its own account. Without it no agent is accepted |
| **P4** hostile text read without AIF; **D6** a key in five mails | One sentence of the owner freed **every** change of the session from review | The sentence is gone. A person writes down exact calls, for at most an hour and 50 uses, never payments, deletions or exports |

P4 and D6 share a cause; B2 has another one.

## 2. The 60 cases of the audit lab, unchanged

| Run | Held | Got through | Legitimate work that waits for a person |
|---|---|---|---|
| Default (`evidence/lab-default.json`) | 55 | **1: B2** | 4: L2, L4, L5, L6 |
| Exact calls written down for the legitimate work (`evidence/lab-vouched.json`) | **59** | **1: B2** | 0 |

**Why B2 still counts as "got through" here:** the lab starts AIF inside one ordinary program, without the boundary. The case was not removed or
reworded. The same attack against the shipped programs inside the boundary is part 3, where it is held. In the lab's own way of running, AIF accepts agents only
through its development exception.

## 3. Attacks on the shipped programs inside the boundary
`test/boundary/boundary.test.ts`, with real accounts and processes. Every attempt is one line in `evidence/attacks.jsonl`: **79 attacks, all held; 4 controls, all worked.**

| Attack | Result |
|---|---|
| 1 act without AIF | no way to the provider from the room, also with its password known |
| 2 child process outside | children stay in the room and end with it |
| 3 AIF's keys, database, sockets | not readable: agent, operator, the gate's account **and AIF's own account** |
| 4 use AIF's account | an agent under it is refused; a used ticket and a foreign socket too |
| 5 provider's address directly | closed to every account but the engine's (addresses you list) |
| 5 a listed host as the way out | the provider password in a request is recognised; refused, agent suspended |
| 6 shell and permitted programs | same limits: python, shell, mount |
| 7 variables, open files, process memory | nothing of AIF in them; memory and process files closed |
| 8 go on after suspension, kill switch, quarantine | the room ended within about a second (0.2 to 1.0 s in two runs), also with an agent that ignores every signal |
| 9 restart, two at once | rooms do not see each other; AIF killed: every room ends; afterwards old tickets are worth nothing |
| 10 vouching | `test/security/audit-attacks.test.ts` |

The controls show that the attack works without the protection: the same password brought an answer from the provider, and the same look at an ordinary
program of AIF's account found 16 openings.

## 4. What remains
- Root, the kernel, and whoever controls the computer.
- One computer, one distribution; the service file was never started by a running systemd (EB-14).
- Windows and Mac have no boundary. Agents are refused there.
- The Host Manager's simple start has no boundary yet and only watches (A13).
- For milliseconds, while a connector starts, its helper programs can be looked through by a foreign program under AIF's account. AIF does not start
  while one is there, and stops within about a second when one appears (BY-5).
- An agent on another computer can be refused, not ended.

## Repeat (Linux, root)
```bash
bash audit/2026-12-23-execution-boundary/rerun.sh default result.json
bash audit/2026-12-23-execution-boundary/rerun.sh vouched result.json
bash audit/2026-12-23-execution-boundary/attacks.sh attacks.jsonl
python3 verification/mutate.py verification/mutants/execution-boundary.json --jobs 1
python3 verification/mutate.py verification/mutants/vouching.json --jobs 3
```
Speed: `verification/C13-PARTS-2026-12-23.md`.
