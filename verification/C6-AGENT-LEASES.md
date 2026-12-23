# C6: short-lived agent credentials (leases)

**Replaced on 2026-12-23** by `docs/platform/CREDENTIALS.md`: leases no longer exist. Kept as history; its sabotage set is in `verification/mutants/retired/`.

Date 2026-12-22. Branch `high/c6-agent-leases`. Class **High** (engine, HTTP). **Merged on 2026-12-22 under the owner's mandate.**
Criterion 6 stays **PARTIAL**.

## Problem
An agent key works for 90 days. Whoever copies it from an agent's memory, log or traffic can act as that agent until someone notices.

## Change
- `POST /v1/agent/lease` with the agent key and a session id returns a lease (`aifl.…`).
- A lease works for one session. It lasts 15 minutes by default and at most 1 hour, and never outlives the session or the key.
- Suspending, rotating or revoking the agent ends its leases at once, in every process on the same database.
- A lease cannot obtain another lease.
- With `AIF_REQUIRE_AGENT_LEASE=1` the agent key is accepted only for obtaining a lease. A trusted launcher can then hold the key, and the
  agent process holds only the lease.
- Leases are signed with the existing token key. No database change.

## Also fixed: L-1 (Low, found while reading the code)
An agent key past its 90 days could still read back the stored result of a request it had completed, through the library and MCP paths.
Nothing was executed again, and the HTTP path was not affected. The key's age is now checked first.

## What it does not do
- **Off by default.** Until the owner turns the requirement on, a stolen agent key still works as before.
- A thief can use a stolen lease until it expires. It is not bound to a machine or a connection.
- A single lease cannot be cancelled on its own; suspend the agent or rotate its key.
- The long-lived key still has to be stored somewhere safe, and it can still buy leases for live sessions.
- (Solved after the merge) With `AIF_REQUIRE_AGENT_LEASE=1` the MCP servers obtain and renew leases themselves, also through the engine socket.

## Evidence
- `test/http/agent-lease.test.ts`: 12 tests (5 on each of memory and SQLite, 2 on the engine).
- `verification/mutants/agent-lease.json`: 18 deliberate breaks, all noticed. AL3 first survived, because the HTTP submit has a second check
  behind the first; the test now also covers `authorize` and the in-process path.
- The pinned route list in `test/http/rbac.test.ts` has one new entry, `POST /v1/agent/lease`.

    node --no-warnings --test test/http/agent-lease.test.ts
    python3 verification/mutate.py verification/mutants/agent-lease.json --jobs 3
