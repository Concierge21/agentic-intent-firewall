# Agent rooms: where agents may run

An agent under the same user account as AIF could read AIF's keys and the provider passwords and act on its own. So AIF accepts agents **only from an agent room that it has examined itself**. Everything else is refused, by default, since 2026-12-23.

**First: AIF itself must run inside its [boundary](BOUNDARY.md).** A room around the agent proves nothing while other programs can read AIF's keys. Without the boundary also an agent in a sound room is refused (`ENGINE_NOT_PROTECTED`). Start agents with `src/boundary/main.ts agent`; `src/agent-room/main.ts` alone is for development with the exception below.

| The agent runs | AIF |
|---|---|
| in an agent room on this Linux computer | examines the room, then accepts |
| under AIF's account, or as administrator | **refuses** |
| under another account of this computer, outside a room | **refuses** |
| on Windows or Mac, same computer as AIF | **refuses**. See [PLATFORMS.md](PLATFORMS.md) |
| on another computer | **refuses**, unless you list that computer's address. AIF cannot see how the agent runs there; you vouch for it |
| in a room that has ended or cannot be examined | **refuses** |

Each refusal raises the incident "Agent not isolated", once per agent and start. The refusal does the protecting; the incident only informs you.

## The room
| The agent has | It does not have |
|---|---|
| its workspace folder (read and write) | any other file of yours, or any file of AIF |
| system programs and the programs you list (read only) | your terminal, your environment variables |
| AIF's tools | AIF's key for it: the launcher adds that outside |
| the requests you list, to the hosts you list | any other network, not even other programs on this computer |
| an empty home and `/tmp`, gone at the end | administrator rights, a view of other processes, system calls it does not need |

Before the agent's first program starts, AIF examines the room from outside: account, privileges, network, visible files, writable places, system-call filter. At every later call it checks that this same room still runs. When the launcher ends, everything in the room ends.

## What may leave through a listed host
A listed host is not a free pass. AIF opens the encrypted connection and checks every request:

| Check | Result |
|---|---|
| Not one of the listed requests | refused |
| A value only AIF may know: provider password, signing key, agent key. Also as base64, hex, backwards or in pieces | refused, critical incident, **agent suspended** |
| Text of a file listed under `confidential` | refused, incident |
| Other credentials, personal data, your organization's terms, long unreadable data | replaced by a mark; the rest is sent |
| A request that makes the provider contact others: its own web tools, MCP servers, files by address | refused |
| Not JSON, too large, too many in a minute | refused |
| Agent suspended, kill switch on, or session ended | refused |

AIF adds the sign-in itself; the agent never holds the model key. Every request is written to the audit (host, path, size, what was replaced; not the text).

## Set it up (Linux)
1. AIF must run with `AIF_ENGINE_SOCKET` set. `npm start` does this (`<home>/host/engine.sock`).
2. Register the agent and open a session in AIF. Save the session's one-time ticket (`CREDENTIALS.md`) in a file, `chmod 600`. It is valid for ten minutes and opens the room once; for the next start get a new one.
3. Make a workspace folder. If AIF runs as administrator, give it to an account of its own: `chown -R 60599:60599 <folder>`. Files that look like keys (`.env`, `id_rsa`, `credentials.json` …) must not be in it; AIF refuses to start.
4. Write the agent file, `chmod 600`:

```json
{
  "engineSocket": "/home/me/.aif-host/host/engine.sock",
  "ticketFile": "/home/me/agent-files/ticket",
  "workspace": "/home/me/agent-work",
  "programs": ["/opt/my-agent"],
  "confidential": ["/home/me/lists/customers.csv"],
  "hosts": [{
    "host": "api.model-provider.example",
    "requests": ["POST /v1/messages"],
    "credential": { "file": "/home/me/agent-files/model.key", "header": "x-api-key" }
  }],
  "env": { "MODEL_API_KEY": "set-by-aif" },
  "command": ["/opt/my-agent/bin/agent"]
}
```

5. Start it **under AIF's account**: `node src/agent-room/main.ts agent.json`. A command after `--` replaces `command`.
6. Point the agent to AIF's tools. `/aif/mcp.json` in the room is a ready MCP configuration (command `/aif/node`, argument `/aif/mcp.mjs`).

Many agent programs refuse to start without a key. `"MODEL_API_KEY": "set-by-aif"` is a placeholder; AIF replaces it on the way out.

| Setting for a host | Meaning |
|---|---|
| `requests` | exactly these, such as `"POST /v1/messages"`. `*` stands for one part of the path |
| `credential` | `file`, `header` (default `authorization`), `prefix` (default `Bearer ` with `authorization`) |
| `headers` | further request headers that may pass |
| `port`, `maxRequestBytes`, `maxRequestsPerMinute` | default 443, 4,000,000 and 60 |
| `address`, `allowPrivateNetwork`, `caFile` | for a server of your own |

| Other setting | Meaning |
|---|---|
| `upstreamProxy` | `"env"` or an address, if your network needs a proxy. That proxy then resolves the names |
| `passEnv`, `env` | variables for the agent. **It can read them:** no keys |
| `keyFile`, `sessionFile` | the old long-lived key and its session. Only during a migration (`CREDENTIALS.md`) |

## What the agent may change
AIF does not see what the agent reads in its workspace, or what the model answers. So by default a person approves each change it asks for. See "What an agent reads without AIF" in `CREDENTIALS.md`.

## Moving existing agents
Since 2026-12-23 also: from old keys to tickets, `CREDENTIALS.md`. A room file with `leases` is refused with an explanation.

**Affected:** every agent that called AIF directly: MCP gateways started by the agent program (`src/mcp/server-main.ts`, `src/mcp/socket-main.ts`), agents that call the HTTP address, and rooms with the old `hosts` list.

1. See which agents are affected: `node src/cli.ts agent-report`. It changes nothing.
2. **Agent on this Linux computer:** set up a room as above.
3. **Agent on another computer:** list its exact address. With `npm start`: `"remoteAgents": ["192.0.2.10"]` in `host/config.json`; otherwise `AIF_REMOTE_AGENTS=192.0.2.10`. No names, no ranges, not this computer.
4. **Agent on Windows or Mac:** run AIF and the agent in a Linux virtual machine, or the agent on another computer.
5. **Old room file:** `"hosts": ["api.example.com"]` is refused. Use the form above. `*.name` no longer exists. Move the model key from `passEnv` to `credential`.
6. `requireAgentIsolation` and `AIF_REQUIRE_AGENT_ISOLATION` have no effect any more: the strict behaviour is always on.

### Exception for development
For work on AIF itself, without real providers. Write `<home>/host/development-exception.json` (or name a file in `AIF_DEVELOPMENT_EXCEPTION_FILE`), `chmod 600`, and restart:

```json
{ "agents": ["agt_0123456789abcdef"], "until": "2026-12-24T09:00:00Z", "reason": "testing the new connector file" }
```

- Named agents only, at most 24 hours, then the refusal is back by itself.
- AIF does not start with it when `NODE_ENV=production`, when it listens on the network, or when a connector reaches anything but this computer.
- You see it in the start message, the service status, an incident, and the audit.

## What it does not do
- **It cannot stop every leak to a listed host.** A model provider must receive text. An agent that describes something in its own words, or spells it in tiny pieces over many requests, gets through. Inspection finds copies and usual disguises. Do not put into the workspace what the model provider must not see.
- `confidential` compares text. Changed wording is not recognised, and neither are pictures.
- Long unreadable data is removed, so an agent cannot send pictures or PDF files to its model.
- Only sign-in with a fixed key is supported, not browser sign-in or signed requests.
- Programs must honour `HTTPS_PROXY`. Others have no network. Programs with a fixed certificate do not work.
- Files the agent writes are not checked. Look at them before you run them outside the room.
- A flaw in the Linux kernel could still break the room. The system-call filter makes that harder. The filter for ARM processors was never tested on one.
- There is no limit for total memory or processor time.
- Whoever already runs under AIF's account can do what AIF can do. A room keeps agents out of that account; it does not protect the account.
