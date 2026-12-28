# Changelog

## Unreleased

**Breaking: own notifiers (since 2026-12-27)**
- A notifier needs `orgId`, one for each organization, and gets `{ id, body }` instead of the approval. Send `body` as it is.
- Receivers get version 1 of the notice. `type`, `approvalId`, `orgId`, `agentId`, `tool` and `reasons` are gone; `approvalId` is now `workflow`.

**Changed on branch `security/2026-12-28-ntf1-remediation` (not on `main`)**
- Webhooks and alerts: redirects are final, not tried again. An address in a private network is refused unless `allowPrivateNetwork` is set. **Who has such a receiver has to set it**, otherwise nothing arrives and the audit says `DESTINATION`.
- The audit field `state` says `PENDING`, `DELIVERED`, `FAILED` or `UNKNOWN`. The text for "nobody knows" is now `delivery NOT confirmed: ...`; before, it was `NOT delivered: ...`.
- A notice that a stopped program left unfinished is sent again after the restart, at most 3 rounds. The receiver can get the same `id` twice. An own notifier has to say where it goes (`destination`) for this.
- `onNotify` of the internal agents may return a promise; a failure no longer ends the program.
- Database step 13 (one new table). An older AIF refuses a database that has it: keep a backup from before the update.
- Alerts of the Host Manager that wait during the update and were queued by an older version are given up, with a record.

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
