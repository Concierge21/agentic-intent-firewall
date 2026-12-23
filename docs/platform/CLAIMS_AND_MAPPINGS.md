# Claims register and framework mappings

## Claims
| Claim | Allowed? | Evidence or reason |
|---|---|---|
| "Every action routed through AIF is authorized before it runs" | Yes, with "routed through AIF" | engine tests |
| "AIF's own agents are subject to AIF" | Yes | `test/ops/boundary.test.ts` |
| "Eight attack scenarios refused in a reproducible lab" | Yes | `src/lab/` |
| "Backups are proven by restoring them" | Yes, add "on the same machine" | `test/ops/agents.test.ts` |
| "Independently verified", "certified", "enterprise-grade" | **No** | no outside review |
| "Works with any agent" | **No** | one framework, two clients |
| "Under 50 ms" | **No** | fails with 4 processes (73 to 105 ms) |
| "Zero code" | **No** | criterion 14 fails |
| "Exactly-once payments" | **No, never** | depends on the provider |
| "Immutable audit" | **No** | same administrator, same host |
| "Autonomous AI security team" | **No** | the agents are rule-based and scheduled |
| "SOC 2 / ISO / AI Act compliant" | **No** | mappings below are not compliance |

## OWASP Top 10 for Agentic Applications
Our reading; not reviewed by OWASP. ASI01 to ASI03 are confirmed by the sources we read. Check the other items against the full list before publishing a complete mapping.

| Risk | AIF today | Gap |
|---|---|---|
| ASI01 Agent goal hijack | taint boundary, contracts, quarantine | no test with a strong model |
| ASI02 Tool misuse | grants, caps, DLP, destinations, approvals | tools outside AIF |
| ASI03 Identity and privilege abuse | five-minute credentials, epochs, floors, second administrator | no delegation; one computer only |

## NIST
NIST published ten **design tenets** for agent identity on 27 October 2026. They are a starting blueprint, not a standard. From the summary we read:

| Theme | AIF |
|---|---|
| each agent has its own identity, traceable to a person | yes |
| minimal, temporary, revocable access | partly: customer keys last 90 days; internal agents' keys last one run |
| what an agent may do is decided apart from what it tries | yes |
| people are involved when stakes rise | yes |
| a trail the agent cannot alter | yes against the agent; not against the host's administrator |
| limited delegation | no: delegation is refused outright |

## Other frameworks
- **EU AI Act.** High-risk duties for Annex III uses now apply from 2 December 2027 (Regulation (EU) 2026/1744). AIF's logs and approvals may help a customer with record-keeping and human oversight. Whether a customer's system is high-risk is a legal question for them.
- **SOC 2, ISO 27001, NIST AI RMF.** Not started. They assess an organization, not only software. Begin when a pilot customer asks.
