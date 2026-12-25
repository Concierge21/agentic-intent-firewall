# AIF architecture

Written 2026-12-23 from the code at `host-runtime-v1-rc1`. Details: `README.md`, `completion/AIF_EXECUTION_AND_RECOVERY_PROTOCOL.md`, `docs/platform/BLUEPRINT.md`, `docs/host/SECURITY.md`.

```
agent ─► HTTP API or MCP gateway ─► enforcement engine ─► adapter ─► outside system
                                        │
                     policy · contracts · taint · DLP · approvals · limits
                                        │
                        SQLite database + rollback anchor + audit chain

owner's browser ─► front door ─► dashboard server ─► HTTP API
```

| Part | Where | Job |
|---|---|---|
| Enforcement engine | `src/gateway.ts` and the modules it calls | The only place that allows, holds or blocks. Deterministic: no AI model decides |
| Storage | `src/sqlite/` | Seven migrations; detects an older database being put back; backup and restore with lockdown |
| Operations | `src/operations.ts`, `src/sqlite/` | One intention, one effect: recognizes a repeat whoever asks, and gives the provider a key that follows the operation |
| Execution journal | `src/eij.ts`, `src/sqlite/` | Records intent before an outside call. An unknown outcome is held for a person, never repeated |
| Keys | `src/keys.ts`, `src/keyring.ts` | Separate keys per purpose, rotation. Stored on the same host |
| Agent credentials | `src/credentials.ts`, `src/agent-proof.ts` | One-time ticket, five-minute credential on the agent's own key, a signed proof per request. Every way in goes through `Firewall.admitted` (`docs/platform/CREDENTIALS.md`) |
| Pieces sent over several calls | `src/outgoing.ts` | Encrypted, one day |
| Boundary around the engine | `src/boundary/`, `deploy/linux/aif.service` | Keeper (root) starts the engine under its own account, attacks it from outside, examines and ends agent rooms. Without it no agent is accepted (`docs/platform/BOUNDARY.md`) |
| AIF's own account | `src/account.ts` | Watches whether an account is shared, where there is no boundary |
| HTTP API and sign-in | `src/http/`, `src/auth/` | Roles, rate limits, tenant isolation |
| MCP gateway, egress client | `src/mcp/`, `src/egress.ts` | Agent access through MCP; outbound connection checks |
| Witness (prototype) | `src/witness/` | Outside record of audit checkpoints; so far on the same host |
| Dashboard | `dashboard/` | Fixed route list; the only write it can make is an approval decision |
| Internal agents | `src/ops/` | Five rule-based agents, themselves limited by AIF; signed change pipeline |
| Attack lab | `src/lab/`, `lab/` | Repeatable attack demonstrations |
| Host runtime | `src/host/`, `launch/` | Local start, supervision, optional remote access |

**Trust boundary.** Whoever is root on the host controls the database, keys and logs. Other accounts, AIF's own included, do not, inside the boundary (Linux). One host only: nothing multi-host is built (Q63).

**Invariants.** Fail closed. Untrusted data cannot start a state change by itself. Policy is checked again at execution. A used approval stays used. The database is never reachable from a network.
