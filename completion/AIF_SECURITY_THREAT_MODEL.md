# AIF security threat model (Session 1 baseline)

**Principle.** Intelligence is not authority. The agent, its context, tool outputs, adapters and providers are untrusted. Owners and administrators are trusted **only** through authenticated, RBAC-checked, audited paths.

## Assets
- authority to cause external effects (payments, deletes, messages, IAM changes);
- sensitive data (secrets, PII, financial identifiers);
- the integrity of decisions and lineage (the audit chain, the ledger, the EIJ);
- availability of enforcement.

## Trust boundaries and threats

| Boundary | Threat | Control in this build | Gap |
|---|---|---|---|
| Agent → AIF API | stolen key; replay; forged token; key-holder forging (P-8) | key hash; epoch; single-use token; stored-record binding; key lifetime | no human principal in the token; HMAC only |
| Content → session | direct and indirect injection; homoglyph, encoded or multilingual payloads | taint (untrusted by default); normalization and decoding; approval or block on state change | pattern detection is incomplete |
| Session → action | intent drift; cumulative abuse; confused deputy | optional intent contract; cumulative checks in the transaction; scope tools; grants | contracts are optional |
| Payload → outside | exfiltration of secrets or PII; encoding | DLP with views; secret block on all writes; destination deny-by-default | DNS, redirects, rebinding; AIF has no egress client |
| Result → agent | sensitive data returned to the model | structure-preserving redaction | no per-org classification |
| AIF → adapter/provider | duplicate or late effects; ambiguous outcomes | ledger; EIJ at most one dispatch; UNKNOWN hold; provider-class hold for unverified live providers | no prevention of late effects; no real providers |
| Adapter (in-process) | a malicious adapter has the AIF process's privileges | **none**: adapters run in-process | process, credential and egress isolation needed (Batch G) |
| Admin → policy, tools | classification downgrade (P-24); IAM tools as `write` (P-22) | RBAC plus audit | P-22 and P-24 open |
| Database → restore | rollback; replay after restore | rollback anchor; recovery lockdown | not multi-host; the EIJ shares the database |
| Operator → secrets | key exposure | the signing key is validated; secrets are not logged | single HMAC key for everything |
| Worker pool | starvation; deadlines | an explicit queue deadline (C8) | — |

## Out of scope in this build
Model-provider traffic; physical and host compromise; multi-host failover (designed in R17 and R17RD, **not built**).
