# AIF security threat model (updated at the end of Session 2, 2026-12-01)

**Principle.** Intelligence is not authority. The agent, its context, tool outputs, adapters and providers are untrusted. Owners and administrators are trusted **only** through authenticated, RBAC-checked, audited paths.

## Assets
- authority to cause external effects (payments, deletes, messages, IAM changes);
- sensitive data (secrets, PII, financial identifiers);
- the integrity of decisions and lineage (the audit chain, the ledger, the EIJ);
- availability of enforcement.

## Trust boundaries and threats

| Boundary | Threat | Control in this build | Gap |
|---|---|---|---|
| Agent → AIF API | stolen key; replay; forged token; key-holder forging (P-8) | key hash; epoch; single-use token; stored-record binding; key lifetime **on every agent path**; human principal `hp` re-checked at execution (P-9) | HMAC only; **no key rotation** |
| Content → session | direct and indirect injection; homoglyph, encoded or multilingual payloads | taint (untrusted by default); normalization and decoding; approval or block on state change | pattern detection is incomplete |
| Session → action | intent drift; cumulative abuse; confused deputy | **mandatory** intent contract with expiry and version binding; cumulative checks in the transaction; scope tools; grants | multi-step corpus; operator opt-out exists |
| Payload → outside | exfiltration of secrets or PII; encoding | DLP with views; secret block on all writes; PII in writes needs approval; per-org policy and terms; destination deny-by-default | split values; DNS, redirects, rebinding; AIF has no egress client |
| Result → agent | sensitive data returned to the model | structure-preserving redaction; per-org terms; 189-case corpus | split values; images; compressed data |
| AIF → adapter/provider | duplicate or late effects; ambiguous outcomes | ledger; EIJ at most one dispatch; stored-outcome replay; UNKNOWN hold; class = weaker of declaration and verification; reconciliation only for verified P1–P3 | no prevention of late effects; no real providers |
| Adapter (in-process) | a malicious adapter has the AIF process's privileges | **none**: adapters run in-process | process, credential and egress isolation needed (Batch G) |
| Admin → policy, tools | classification downgrade (P-24); IAM tools as `write` (P-22) | RBAC plus audit; name-based floors (P-22); loosening needs a second administrator (P-24) | names can evade floors |
| Database → restore | rollback; replay after restore | rollback anchor; recovery lockdown | not multi-host; the EIJ shares the database |
| Operator → secrets | key exposure | the signing key is validated; secrets are not logged | single HMAC key for everything; no rotation |
| Audit store → history | tail truncation, rollback, rewrite (P-29) | hash chain; signed off-host checkpoints; checkpoint creation needs `integration:manage` | same key signs chain and checkpoints: **not immutable** against someone holding storage and key |
| MCP client → AIF | tool discovery leaks; injected tool output; missing stable ids | discovery = granted in-scope tools only; full AIF path per call; ids via `_meta` | one client tested; the agent may have other routes (no sandbox proof) |
| Counters → restart | rate/loop/breaker reset by restart | durable counters (P-26) | multi-host |
| Worker pool | starvation; deadlines | an explicit queue deadline (C8) | — |

## Out of scope in this build
Model-provider traffic; physical and host compromise; multi-host failover (designed in R17 and R17RD, **not built**).
