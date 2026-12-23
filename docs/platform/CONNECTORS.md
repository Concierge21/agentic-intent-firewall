# Connectors: letting AIF act

Without connectors AIF can only refuse or hold actions. A connector file tells it which outside services it may use, and how.

## What a connector gets
| | |
|---|---|
| The password | Never. AIF adds it when it sends the request |
| Files of AIF, other processes | Do not exist for it |
| Network | None. It asks AIF, by name, for a request you configured |
| What is sent | AIF writes address and content from the approved values. At most once, unless you allow more |
| After the action has ended, or was refused | Nothing can be sent any more |
| A forbidden request | Refused, written to the audit, incident raised, action reported as failed |

## Set it up
1. Put the password in a file of its own, readable by AIF only: `chmod 600`.
2. Write the connector file. With `npm start` it is `<home>/host/connectors.json`; otherwise set `AIF_CONNECTORS_FILE`. Also `chmod 600`.
3. Register each tool in AIF with `adapter` = the connector's name and the same tool name.
4. Restart AIF. If the file is not safe, AIF does not start and says why.
5. MCP agents: start AIF with `AIF_ENGINE_SOCKET` and give the MCP gateway the same setting. Started on its own, the gateway has only simulated demo tools.

```json
{ "connectors": [ {
  "name": "pay", "type": "http", "origin": "https://api.pay.example",
  "credential": { "file": "/home/me/.aif-host/secrets/pay.token" },
  "tools": { "issue_refund": { "requests": { "send": { "method": "POST", "path": "/v1/customers/{customer_id}/refunds" } } } }
} ] }
```

| Setting | Meaning |
|---|---|
| `type` | `http`: AIF's own code, one request per tool. `module`: a program, given as full path in `module`, in a folder of its own |
| `origin` | The only address. Must be https. This computer or a private network only with `"allowPrivateNetwork": true`; cloud metadata addresses never |
| `credential.header`, `prefix` | Default `authorization` and `Bearer ` |
| `path` | `{name}` is replaced by the approved value, safely encoded |
| `query` | Approved values that go into the address |
| `body` | `args` (default, approved values), `none`, or `free`: the module chooses. **With `free` AIF cannot vouch for the content** |
| `times` | How often one action may send it (module only, default 1) |
| `timeoutMs` | Default 8000, at most 9500 |

A module exports `execute(tool, args, { request, idempotencyKey })` and calls `await request('send')`, which gives `{ status, body }`. When AIF runs as administrator, the module folder must be readable by everyone (`chmod -R a+rX`).

## Isolation on your computer
AIF tries it at the start and logs the result as `isolation`.

| Level | Where | Meaning |
|---|---|---|
| `account` | Linux, AIF started as root | Own account, files, network and process view |
| `namespace` | Linux, ordinary user | The same, without a separate account |
| `process` | Windows, Mac, Linux without namespaces | A separate process only. `http` connectors work; **modules are refused** |

## What this does not do
- A hostile module can still give the agent a false answer, or not work.
- An attempt to open files or connections inside the room fails, but raises no alarm. Only forbidden requests to AIF do.
- A flaw in the Linux kernel could break the room. There is no filter for system calls and no fixed limit for its total memory or processor time.
- AIF itself still holds the passwords. An agent under **AIF's own account** can read them (AUD-2): run agents in an [agent room](AGENT_ROOM.md).
- A provider counts as unverified, so payments and other high-impact actions always need a person.
- No real provider has been connected yet.
