# Changelog

## 0.1.0

First public release of the rewritten engine (v0.1.0). An early preview, not for production: no independent security review, and the interfaces can change.

**Included**
- Engine: grants, policies, task contracts, amount and destination limits, exact approvals, kill switch, signed audit chain; in memory or on SQLite with rollback protection.
- MCP gateway and HTTP API with five-minute credentials and signed requests.
- Isolated connectors that hold the provider passwords.
- Linux: agent rooms that AIF examines, and a boundary around AIF's own keys.
- Dashboard with a required second factor for approvals.
- Attack lab with eight scenarios: `npm run demo`, and as a scorecard `npm run lab:report` (table, Markdown, JSON).
- Your own attack as a JSON file against the real engine: `npm run lab:run`.
- Three examples that check themselves: `npm run test:examples`.
- A threat model with the test and the known gap for each threat: `docs/THREAT_MODEL.md`.
- `npm pack` makes a package with JavaScript and types. It is not published on npm.

**Known limits**
- Agents are accepted on Linux only, with AIF started as root inside its boundary. `npm start` only watches.
- The speed target (99 of 100 calls under 50 ms) is missed at 32 calls at once: about 100 ms with one engine, 151 to 171 ms with four engines on one database.
- Detection of hostile text and secrets uses patterns and can be avoided.
- One of the 60 audit cases (B2) still gets through when AIF runs without its boundary.
- Tested with simulated providers on one computer.
- Open findings: [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md).
