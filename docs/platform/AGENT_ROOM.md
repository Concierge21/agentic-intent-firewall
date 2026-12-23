# Agent room: an agent that cannot go around AIF

AIF controls what an agent does **through** AIF. An agent under the same user account as AIF could read AIF's keys and the provider passwords and act on its own. So give it another place.

| Place of the agent | Enough? |
|---|---|
| **Agent room** (Linux, below) | Yes, the supported way |
| Another computer or virtual machine that has no AIF files | Yes |
| Another user account on the same computer | It cannot read AIF's files. It can still use the network freely |
| The same account as AIF, or administrator | **No** |

## What AIF notices
When an agent calls from this computer, AIF asks Linux which account it runs under. Is it AIF's own or the administrator, AIF raises the incident "Agent not isolated", once per agent and start.

**Strict setting:** AIF refuses such agents. With `npm start`: `"requireAgentIsolation": true` in `host/config.json`. Otherwise: `AIF_REQUIRE_AGENT_ISOLATION=1`. It is off by default, because existing agents would stop working.

On Windows and Mac AIF cannot tell the account. It says so at the start, and the strict setting refuses every agent on the same computer.

## The room
| The agent has | It does not have |
|---|---|
| its workspace folder (read and write) | any other file of yours, or any file of AIF |
| system programs and the programs you list (read only) | your terminal, your environment variables |
| AIF's tools | AIF's key for it: the launcher adds that outside |
| encrypted connections to the hosts you list | any other network, not even other programs on this computer |
| an empty home and `/tmp`, gone at the end | administrator rights, a view of other processes |

A refused address is written to AIF's audit. When the launcher ends, everything in the room ends.

## Set it up (Linux)
1. AIF must run with `AIF_ENGINE_SOCKET` set. `npm start` does this (`<home>/host/engine.sock`).
2. Register the agent and open a session in AIF. Save key and session id in two files, `chmod 600`.
3. Make a workspace folder. If AIF runs as administrator, give it to an account of its own: `chown -R 60599:60599 <folder>`.
4. Write the agent file, `chmod 600`:

```json
{
  "engineSocket": "/home/me/.aif-host/host/engine.sock",
  "keyFile": "/home/me/agent-files/agent.key",
  "sessionFile": "/home/me/agent-files/session.id",
  "workspace": "/home/me/agent-work",
  "programs": ["/opt/my-agent"],
  "hosts": ["api.model-provider.example"],
  "passEnv": ["MODEL_API_KEY"],
  "command": ["/opt/my-agent/bin/agent"]
}
```

5. Start it: `node src/agent-room/main.ts agent.json`. A command after `--` replaces `command`.
6. Point the agent to AIF's tools. `/aif/mcp.json` in the room is a ready MCP configuration (command `/aif/node`, argument `/aif/mcp.mjs`).

| Setting | Meaning |
|---|---|
| `hosts` | `name` (port 443), `name:port` or `*.name`. Empty: no network |
| `upstreamProxy` | `"env"` or an address, if your network needs a proxy. That proxy then resolves the names |
| `passEnv`, `env` | Variables for the agent. **It can read them:** hand over its model key, nothing else |
| `leases` | `true`: use short-lived keys |

## What it does not do
- **A listed host can receive anything the agent has seen.** The connection is encrypted, so AIF cannot look inside. List only the model provider.
- Programs must honour `HTTPS_PROXY`. Others have no network.
- Files the agent writes are not checked. Look at them before you run them outside the room.
- A flaw in the Linux kernel could break the room. There is no filter for system calls, and no limit for total memory or processor time.
- AIF cannot recognise a program that already runs under AIF's account and pretends to be a launcher. The check finds wrong setups, not attackers.
- Interactive terminal programs were not tested.
