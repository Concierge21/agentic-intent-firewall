# Agent credentials: short-lived, bound, revocable

Since 2026-12-23, always on. There is no setting to switch it off. Code: `src/credentials.ts`, `src/agent-proof.ts`. Tests: `test/security/stolen-credentials.test.ts`.

## In short
An agent no longer has a password. For one session it gets a **ticket**, once. With the ticket it registers a key it made itself, and AIF gives that key a **credential** for five minutes. Each request is signed with the key and counts once.

| Thing | Lives | Worth when stolen |
|---|---|---|
| Ticket `aife.…` | 10 minutes, one use | Whoever is first gets in. If the thief is first, the real agent's attempt ends both and raises an incident |
| Credential `crd_…` | 5 minutes (at most 15), never longer than the session | Nothing without the key |
| Proof `aifc.…`, sent with a request | 30 seconds, one use, one request | Nothing: used, and good for no other request |
| The private key, in the launcher's memory | until the next renewal, then a new one | **That session**, from the same place, until someone notices or the next renewal. See the limits |
| Old agent key `aifk.…` | stored since before | Nothing. It opens no action. AIF records the attempt |

A credential is bound to: agent, organization, session, the person who opened it, the place (the examined room, or the address of the other computer), the tools, and the policy and contract in force. If one of them changes, it stops.

## Renewal
The launcher renews after two thirds of the time, each time with a **new** key. A renewal is a new decision: the agent, session, policy and rights are read again. Tools can only stay or become fewer. A right somebody took away and gave back needs a new ticket.

Two renewals of one credential mean two holders. AIF ends both.

## Ending
| You want to stop | Do | Effect |
|---|---|---|
| One credential | `POST /v1/credentials/<id>/revoke` | with everything renewed from it |
| One session | `POST /v1/sessions/<id>/end` | at once |
| One agent for now | `POST /v1/agents/<id>/suspend` | at once |
| **A stolen agent** | `POST /v1/agents/<id>/compromised` | suspended, all credentials, tickets, sessions, approvals and the old key ended |
| Everything | the kill switch | at once |

`GET /v1/credentials` lists what is in force. "At once" means: the next check in any AIF process on this database, and a call already on its way is cut within about a tenth of a second. What the provider had already accepted has happened; AIF records it as unknown.

## Setting up an agent
1. Open a session: `POST /v1/sessions`.
2. Get its ticket: `POST /v1/sessions/<id>/ticket` (asks for your password), or on the AIF computer:

```bash
node src/cli.ts issue-ticket --org <org> --user <you> --session <id> --out /path/ticket
```

3. Give the ticket to the launcher, not to the agent:
   - agent room: `"ticketFile": "/path/ticket"` in `agent.json`;
   - MCP server: `AIF_AGENT_TICKET_FILE=/path/ticket`;
   - your own program over HTTP: `HttpAgent` in `src/http/agent.ts`.

A restarted agent needs a new ticket.

### Signing over HTTP yourself
- `POST /v1/agent/credential` with `Authorization: Bearer <ticket>` and `{publicKey, possession}`. `publicKey`: Ed25519, 32 bytes, base64url. `possession`: signature over `aif-agent-key-1\n<sha256 of the ticket>\n<publicKey>`.
- Every other request: `Authorization: Bearer aifc.<base64url of {"c":credential id,"n":nonce,"t":time in ms,"op":"POST /v1/agent/submit","h":sha256 of the exact body}>.<signature>`.
- The precise form is in `src/agent-proof.ts`. Use it rather than writing your own.

## What an agent reads without AIF
An agent in a room or on another computer reads files and pages AIF never sees. They can contain instructions from strangers. So its session counts as having read something untrusted **from the start**: reading works, **changes wait for a person**, exports are refused.

### Exact calls decided in advance
If you already know a change the agent should make, write that call down when you open the session. It then runs without another question:

```json
{ "objective": "…", "allowedTools": ["update_ticket"],
  "vouched": [{ "tool": "update_ticket", "args": { "ticket": ["T-1"], "status": ["open", "waiting"] },
                "uses": 2, "until": 1767225600000, "reason": "Reopening the ticket of this morning's call" }] }
```

- It covers this tool with exactly these arguments and values, no other; at most 50 times and one hour. The count survives a restart and writing it down again.
- **Never** for payments, deletions and exports. Each of those waits for a person.
- It ends when you withdraw it, lose the right to open sessions, or AIF suspects an attack, or the agent read something from a stranger **through** AIF.
- Every other rule still applies: destinations, secrets, policy, amounts, limits. Each use is in the audit, with your name and reason.

Until 2026-12-23 one sentence (`outsideContentTrusted`) freed all changes of a session from review. Hostile text could use that (cases P4, D6). The field no longer exists: a new session with it is refused, and in a stored one it has no effect.

## Moving an existing installation
The database is upgraded at the first start (step 11). Back it up first. Old agent keys then open nothing.

1. See who still uses an old key: `node src/cli.ts agent-report`.
2. If you cannot move all agents at once, allow old keys **to register only**, for at most 30 days: `AIF_LEGACY_AGENT_KEYS_UNTIL=2027-01-15T00:00:00Z`, or `"legacyAgentKeysUntil"` in `host/config.json`. The key then works as a ticket does; it never carries out an action. Each use is recorded, and every start warns.
3. Move each agent to a ticket (above). In room files replace `keyFile` and `sessionFile` by `ticketFile`, and remove `leases`.
4. Remove the setting. `POST /v1/agents/<id>/rotate-key` makes the old key void for good.
5. Agents that change things: write down the exact calls under `vouched`, or approve their changes. Remove `outsideContentTrusted`.

Leases (`aifl.…`, `AIF_REQUIRE_AGENT_LEASE`) are gone. The setting does nothing any more.

Administrators' sign-in is separate (password, second factor, `aift.…` tokens). An agent credential opens no administrator route, and the other way round.

## Several processes, clock, restore
- **Several AIF processes on one computer:** all decisions are read from the database, never from memory. Tested with three processes and a fourth that revokes.
- **Database not readable:** every request is refused.
- **Clock set back:** AIF remembers the latest time it saw and refuses with `CLOCK_UNTRUSTED`. Correct the clock, then `POST /v1/credentials/clock-reset`; all credentials end.
- **Restored or copied database:** AIF does not start with it. The recovery ends every credential and ticket.
- **Old main process on an old copy:** stopped by the rollback anchor.
- **Several computers: not supported and not tested** (EB-1). A database over a network folder is not safe.

## Limits
- Whoever can read the launcher's memory **is** the agent for that session. In the agent room the agent itself cannot. If the real agent has stopped, such a thief can keep renewing from the same place until the session ends (at most one hour). Make sessions short.
- A listed remote computer is known by its address only.
- This stops lasting misuse of a stolen credential. It does not make an agent well-behaved: with its own credential it can do everything you granted it.
- Tested by the author. No outside party has reviewed it.
