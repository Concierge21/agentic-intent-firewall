# Commercial plan

**No customer evidence exists yet.** Every price and segment below is a hypothesis.

## Competitors
Facts and sources: `research/competitors.json`. Several sources are competitors' own pages; check with the vendor before comparing in public.

- **Large platforms** (Palo Alto, Check Point, Cisco, SentinelOne, Zscaler, CrowdStrike, F5) sell to security teams that already buy from them. AIF cannot win there now.
- **Free toolkits** (Microsoft, ActionProxy, agent-custody) win on price with developers.
- **Authorization vendors** (Permit.io, Oso, Cerbos, WorkOS) publish prices from $15 per user or $25 per month.

## First customers
AI automation agencies: they connect agents to clients' CRMs and payments, carry the blame when one misfires, and decide quickly. Then AI-native SaaS. Enterprise and fintech only after an outside review.

## Pricing to test
| Package | Hypothesis | Test |
|---|---|---|
| Community | free, self-hosted core | do developers finish setup alone? |
| Developer | $25 to $49 per month | matches published prices nearby |
| Startup / agency | $149 to $299 per month, several client workspaces | would an agency put it in a client's quote? |
| Business, Enterprise | quoted: single sign-on, private deployment, key management | not before the review |

## Pilot: 3 to 5 design partners, 6 weeks
**Condition:** synthetic or sandbox accounts only. AIF is not cleared for production.

| Measure | How |
|---|---|
| Time to protect the first workflow | clock, from install to first refused attack |
| Coverage | protected actions out of all actions the agent can take |
| Correct refusals and false holds | review every held or refused request with the partner |
| Added delay | `bench/`, on their machine |
| Willingness to pay | ask for a signed letter with a price, not an opinion |

**Stop or rethink if** fewer than 2 of 5 would pay, or if setup takes more than a day.

## Interview questions
1. What did an agent last do that it should not have? What did it cost?
2. Which actions do you refuse to automate today, and why?
3. Who has to say yes before an agent touches payments?
4. What do you use now? What would make you switch?
5. When a payment call times out, what does your agent do?

## Registers
Opportunities: `research/intake.json`, scored by `src/ops/opportunities.ts`. Customers: empty; add an entry per interview.
