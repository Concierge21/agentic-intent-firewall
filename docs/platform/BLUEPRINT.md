# AIF product blueprint

**AIF is an independent execution security layer for AI agents.** An agent asks; AIF decides, holds or refuses; only then does anything reach a business system. Intelligence is not authority, and that includes AIF's own agents.

## What the market looked like in December 2026
1. **The category is being bought.** F5 announced the purchase of Zenity (about $700M, 3 December). Palo Alto bought Portkey, Check Point bought Lakera, SentinelOne bought Prompt Security. Sources: `research/competitors.json`.
2. **The basics are free.** Microsoft's Agent Governance Toolkit is MIT-licensed. ActionProxy, an open-source project, already offers policy, human approval, single-use grants and a hash-chained audit.
3. **So "approval plus audit log" is not a differentiator.** AIF should not lead with it.

## Where AIF can be different
| Difference | Evidence today | Honest limit |
|---|---|---|
| **Uncertain execution.** A payment that times out after it was sent stays UNKNOWN, is never blindly repeated, and survives a restore as UNKNOWN | `src/eij.ts`, provider and recovery tests | tested with stub providers only; not exactly-once |
| **Task-bound intent.** The owner's contract limits kind, tool, amount, destination and count for one task, and changing it voids tokens already issued | session tests, attack lab | no customer has used it |
| **Independence.** No model, agent framework or cloud of its own to favour | architecture | a claim about ownership, not about quality |
| **It governs itself.** AIF's own agents go through AIF, with no exemption | `test/ops/` | same host, same author |

## Three layers
| Layer | Exists | Next |
|---|---|---|
| **Core** | identity, contracts, approvals, DLP, breakers, execution journal, audit | single-writer store (criterion 13), short-lived keys (6), keys off the host (4, 15) |
| **Connect** | REST API, MCP gateway (stdio and Unix socket) | **MCP 2026-07-28**: that version removed protocol sessions, and our gateway still ties a session to a connection. Then framework hooks for tools that never cross MCP |
| **Command Center** | dashboard from Batch 7, operations cycle report, attack lab | show the agents' health, recovery and incident data in the dashboard |

## Order of work
| # | Work | Why now |
|---|---|---|
| 1 | Decide on `chg-dlp-timestamps` | first change waiting in the pipeline; it affects ordinary traffic |
| 2 | Talk to 10 agencies, sign 3 to 5 pilots | every demand score in the register is 0 or 1 because there is no customer evidence |
| 3 | MCP 2026-07-28 support | without it, newer clients will not fit; also moves criterion 14 |
| 4 | Single-writer store | criterion 13 fails |
| 5 | Short-lived agent credentials: done 2026-12-23. Keys off the host: open | criteria 4, 6 and 15; what enterprise reviewers ask first |
| 6 | Independent review | nothing can be called secure before it |
| 7 | Attenuated delegation | useful to multi-agent customers; risky, so after review |

Not planned: an integration marketplace (no integrations to list yet) and our own injection-detection model (large vendors sell one; AIF contains injection without it).

## Longer-term ambition
"Any agent, any model, any business system" is the ambition. It is not a claim: today one framework, two MCP clients and no real provider have been shown.
