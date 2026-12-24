# Agentic Intent Firewall (AIF)

AIF sits between an AI agent and the systems the agent acts on. The agent asks AIF to run a tool. AIF allows the call, holds it for a person, or refuses it, and records the decision.

> **Early development. Do not use it in production.** No independent security review has been done. AIF enforces its decisions on Linux only, started as root inside its boundary. By the project's own [15 criteria](ACCEPTANCE_CRITERIA.md), 0 are independently accepted and 2 fail.

## The problem

Agents now hold tools that send email, change records and move money. An agent also reads text written by strangers, and that text can contain instructions. If the model follows them, a permitted tool does harm. Rules in the prompt depend on the same model that was just misled.

AIF makes the decision outside the model, with fixed rules, before the tool runs. It is meant for:

- developers who give agents access to real tools;
- authors of MCP servers who want limits and approvals in one place;
- security researchers who want attack scenarios they can repeat and extend.

## Quickstart

You need Node.js 22.18 or newer. No API key, no account, no model. From a copy of this repository:

```bash
npm ci
```
```bash
npm run demo
```
```bash
npm test
```

`npm run demo` runs eight attacks against the real engine, with simulated outside systems. It ends with `8 of 8 scenarios as expected`. One of them:

```text
PASS  Unauthorized refund
      Attack:   The agent asks for a refund above its hard cap.
      Control:  The cap is enforced outside the agent, whatever the agent argues.
      attacker  calls issue_refund           DENIED  [AMOUNT_CAP, POLICY]
      agent     calls issue_refund           EXECUTED
      Effects that reached the outside system: 1 (expected 1); audit chain valid, 15 entries
```

`npm test` takes a few minutes. More checks:

| Command | What it checks |
|---|---|
| `npm run typecheck` | types of the whole project |
| `npm run test:dashboard` | builds the dashboard and runs its tests |
| `npm run test:sqlite` | engine tests once more, on SQLite instead of memory |

**Expected results** on Ubuntu 24.04 (x64) with Node 22.24.0: 783 tests, 28 dashboard tests and 68 SQLite tests, no failures. As root nothing is skipped. As an ordinary user 12 tests are skipped, because the boundary needs root. Some tests use `python3`, `openssl` and `util-linux`; as root also `nftables`.

To look at the dashboard, run `npm start` and follow [docs/host/README.md](docs/host/README.md). Started this way, AIF **only watches and accepts no agents**. Agents need the [boundary](docs/platform/BOUNDARY.md).

## How it works

```text
agent in its room  ->  AIF engine  ->  connector  ->  outside system
  (no passwords)       | allow | hold | refuse
                       +-> signed audit chain
```

| Part | Where | What it does |
|---|---|---|
| Engine | [src/gateway.ts](src/gateway.ts) | checks grants, policy, amounts, destinations, rate; runs the call |
| Task contract | [src/intent.ts](src/intent.ts) | limits a session to the task its owner described |
| Approvals | [src/approvals.ts](src/approvals.ts) | a person approves one exact call, once, for a short time |
| Credentials | [src/credentials.ts](src/credentials.ts) | five-minute credentials; every request carries a signature |
| MCP gateway | [src/mcp/gateway.ts](src/mcp/gateway.ts) | offers AIF's tools to MCP clients |
| Connectors | [src/connectors](src/connectors) | hold the provider passwords, isolated from the engine |
| Agent room | [src/agent-room](src/agent-room) | Linux isolation that AIF examines before it accepts the agent |
| Boundary | [src/boundary](src/boundary) | keeps other programs away from AIF's keys, also under AIF's own account |
| Audit | [src/audit.ts](src/audit.ts) | signed, hash-chained records |
| Attack lab | [src/lab](src/lab) | the scenarios of the demo |

If AIF cannot establish that a call is allowed, it refuses it. AIF runs on your own computer, works without a particular model or cloud vendor, and has two direct runtime dependencies: `@modelcontextprotocol/sdk` and `@noble/hashes`.

Configuration, database, HTTP API: [docs/REFERENCE.md](docs/REFERENCE.md). Everything else: [docs/platform/README.md](docs/platform/README.md).

## Known limits

- **Linux only.** On Windows and macOS agents are refused, and AIF was never run there. [Platforms](docs/platform/PLATFORMS.md)
- **Too slow under load.** The target is under 50 ms for 99 of 100 calls. One call at a time takes 14 ms; 32 at once take about 100 ms. [Measurements](verification/C13-PARTS-2026-12-23.md)
- **Detection of hostile text and secrets uses patterns** and can be avoided. AIF therefore relies on limits and approvals, not on detection alone. [Threat model](docs/platform/THREAT_MODEL.md)
- **Payments are not guaranteed to happen exactly once.** That needs help from the provider. After a timeout AIF records "unknown" and does not try again.
- **Only what goes through AIF is protected.** A system the agent can reach another way is not.
- **Tested with simulated providers**, on one computer. Node's SQLite module is still experimental.

Where to check:

| Topic | Document |
|---|---|
| Open and repaired findings | [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md) |
| Audit of 60 attack and control cases, with the bypasses it found | [audit/2026-12-23/REPORT.md](audit/2026-12-23/REPORT.md) |
| The same cases after the repairs, and 79 attacks on the boundary | [audit/2026-12-23-execution-boundary/README.md](audit/2026-12-23-execution-boundary/README.md) |
| What is missing | [ENGINEERING_ROADMAP.md](ENGINEERING_ROADMAP.md), [BLOCKER_REGISTER.md](BLOCKER_REGISTER.md) |

One case of the 60 still gets through when AIF runs without its boundary. The second report explains it.

## Security and privacy

Please do not report a vulnerability in a public issue. Use **Report a vulnerability** under the repository's Security tab. AIF sends no usage data. The demo and the tests use invented data and secrets.

## How this project is made

The maintainer sets the goals, security requirements and limits. Claude Code did most of the design, implementation and testing, and is the author of the commits. All audits listed here were done by the same author as the code; none is independent. The numbered reports in the main folder are kept as they were written and can be out of date.

## Contributing and license

[CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) · [MIT license](LICENSE)
