# The five internal agents

They are **rule-based programs, not language models**. Each can do one thing: ask AIF for a tool call. AIF decides exactly as it does for a customer's agent. A language model could be added later as an adviser that writes text for proposals; it would get the same permissions and no vote.

| Agent | Does | May ask for | Cannot |
|---|---|---|---|
| **Maintenance** | 17 checks: storage, audit chain, data consistency, stuck executions, drift, source, criteria, dependencies, live attack drills, MCP, posture. Compares with the last run, tests proposed changes in a copy | health report, propose, test, notify | verify or approve anything; edit the source |
| **Backup** | snapshot, then a real restore in a throwaway folder: eight proofs, including that old credentials are dead and enforcement works | snapshot, test restore, state readiness, notify | restore over live data (no such function exists) |
| **Verifier** | recomputes the audit chain with separate code; re-checks recovery points; attacks every proposed change with its own test set | own evidence, verdicts | propose changes; pass a change against its own findings |
| **Research** | scores opportunities; refuses items with no source and demand with no customer behind it | one register per run, **held for a person** because its input comes from outside | deploy, change code directly |
| **Active defense** | detects 9 patterns, contains, stores evidence hashes, confirms, watches for recurrence | quarantine a session, suspend an agent, record, notify. **Kill switch: only with a person's approval** | undo its own suspensions; contact any outside system |

The exact table is `src/ops/matrix.ts`. Its hash is pinned by a test, and the change pipeline refuses to touch it.

## Every call passes these gates
1. A key that exists for one run and dies when the run ends (at most one hour).
2. The agent's own Ed25519 signature over the exact request.
3. AIF: grant, contract, rate, data-loss, taint and approval rules.
4. The broker's own second check of the table, and a per-tool limit for the run.
5. An append-only journal entry carrying the agent's signature.

Agents run as separate processes with no environment, no file writing and no child processes.

## Order of a cycle
Maintenance → backup → verifier → backup states readiness → defense → research. `node src/ops/cycle.ts` runs it once; a scheduler repeats it.

- The backup agent can state readiness only after the verifier confirmed the same recovery point.
- If the verifier says FAIL, the change is **held**. A later PASS on the same bytes does not lift it; only a new version does.
- Containment does not wait for this order. Permanent changes always do.

## What this does not give you
- **Independence.** The verifier is separate code by the same author on the same machine. It is not an outside review.
- **A sandbox for hostile code.** Node's permission model is a seat belt; it does not restrict the network. Proposed patches run in a copy without network access, but could read files the broker's user can read.
- **Continuous operation.** Nothing runs until you schedule it.
- **Protection from the host's administrator**, who holds the broker's key and all databases.
- **A deep security review.** The defense agent's review of a change only checks that no incident is open.
- **Fresh research.** The research agent scores what was collected; it cannot browse.
