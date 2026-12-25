# One intention, one effect: payments and other high-impact actions

2026-12-25. **A proposal. Nothing in `src/` has changed.** Class High (`CHANGE_GOVERNANCE.md`): the owner decides before enforcement changes.
Every result below comes from `audit/2026-12-25-idempotency/probe.ts`: the real engine, an invented provider that keeps its own record of payments, one computer.

## The answer in short
Today AIF makes sure that one **request** has at most one effect. It does not make sure that one **intention** has at most one effect.
For payments that is **not enough**: an agent that asks again under a new key pays twice, and nobody is asked. An AI agent does exactly that when it forgets, restarts or believes the first try failed.

AIF should not simply block "the same payment again". Paying the same customer the same amount twice can be right, and the two calls look identical. AIF therefore has to
be told what makes an operation the same one, and **a repeat goes to a person who sees the first one**.

## What happens today

| Case | Second payment? | |
|---|---|---|
| R1 to R4 | no | the same request again, after success or a lost answer; a new key or a new session of the same agent while the outcome is unknown |
| L1, L2 | right | a new try after a certain refusal; two different customers |
| S1 | no | another agent uses a request id that was already used |
| **N1, N2** | **yes** | new key, same details, after the first one succeeded; at once or an hour later |
| **N3** | **yes** | another agent asks for the same refund while the outcome of the first is unknown |
| **N4** | **yes** | same supplier, invoice and amount, only the free note differs, while the first outcome is unknown. The person who approves is not told about the first |
| **N5** | **yes** | a person settles a lost answer as "not paid" by mistake. The new try has a new provider key, so even a provider that removes duplicates pays again |
| **S2** | not paid at all | request ids belong to the whole organization: an agent that uses a predictable id first keeps another agent's payment from running |

Memory and SQLite behave the same. What limits the damage today: amount caps, the daily limit, `maxTotalAmount` and `maxActionsPerTool` in the contract, and
the MCP gateway, which gives an identical call in the same session the same id unless the client sends its own.

## Proposed rules

**1. The owner says what makes an operation the same.** A financial or destructive tool names its identifying arguments:
```json
"operation": { "identity": ["supplier", "invoice"], "scope": "workspace", "remember": "always" }
```
- `identity`: the fields that mean the same business event. Free text such as a note does not belong in it. A business reference (invoice, order, case number) is best.
- `scope`: who is compared. `workspace` (proposed default) covers every agent there. `agent` is narrower, and a loosening that needs a second administrator.
- `remember`: how long a finished one counts. `always` with a business reference, otherwise a time; proposed default 7 days, never below 24 hours.
- Without a declaration AIF compares every argument. That closes N1, N2 and N3 but not N4, so registration warns.

**2. A finished operation is never repeated silently.** The same identity within `remember` gives `REQUIRE_APPROVAL` with `REPEAT_OF_COMPLETED`, not a block. The approver sees when it ran, for how much and its execution number. The approval is bound to exactly "the second time" and cannot be used for a third.

**3. An unfinished operation blocks everyone in scope.** While one is authorized, running or `UNKNOWN`, the same identity is refused for every agent there, also when free text or the amount differs. An approval does not override this; only settling the first one does. Another agent learns that the operation is open, not whose it is.

**4. The provider key follows the operation, not the request.**
`key = H(organization, workspace, tool, identity, occurrence, attempt)`

| What happened | Next key | Why |
|---|---|---|
| answer lost, or a person settled it as "not paid" | **the same** | if it was paid after all, the provider recognizes it (N5) |
| the provider certainly refused | new attempt | some providers repeat their first answer, errors included, for the same key |
| a person approved a second time | new occurrence | it is meant |

If other details changed (the amount), the old key must not be used with them: AIF refuses until the first is settled.

**5. Request ids belong to the agent.** The journal's key becomes organization, agent and id. That closes S2.

**6. What each record holds:** organization, workspace, agent, session, tool, identity hash, occurrence, attempt, execution, approval, contract version, provider key, state and times. *Who may reuse the answer* stays narrow (same agent, same request). *What counts as the same* is wide. The two must not be mixed up.

**7. Unknown stays unknown.** No timer turns it into "failed". No automatic second try. Asking the provider may settle it as paid; "not found" never settles it as not paid. Unchanged.

Everything is decided inside the transaction that claims the approval, the limit and the token, so that two processes cannot both pass. A unique database index on the open operation is the second line.

## Threats

| Threat | Answer | Remains |
|---|---|---|
| A confused or restarted agent asks again under a new key | 2, 3 | it can still ask a person |
| A hostile text makes the agent repeat a payment | 2; taint already asks a person | a person who approves without reading |
| A changed note or spelling hides the repeat | `identity` | wrong or missing declarations; "INV-1" and "INV 1" are different texts |
| Two agents, or two AIF processes at once | 3, one transaction | two AIF installations with separate databases |
| 50 split into 25 and 25 | not a duplicate: contract and daily limits | an owner who sets none |
| An agent blocks others by opening operations on purpose | grants; an unused authorization ends after 30 seconds | an agent with the right to pay an invoice can hold that invoice while its outcome is unknown. Safe, but a person has to act |
| A wrong decision by a person | 4 | providers without keys, or after their key has expired |
| Restoring an old backup | the restore lockdown, as today | what happened after the backup is missing (OR-2, OR-13) |

## What the provider decides

| Class | With these rules | Not possible |
|---|---|---|
| P1, P2 (keys) | duplicates stopped twice, by AIF and by the provider | after the key expires only AIF is left |
| P3 (can be asked) | AIF stops duplicates; asking can settle an unknown one | proof that something did *not* happen |
| P4 (nothing) | a person decides every one, as today | anything after a wrong decision |

Keys do not live for ever, and the published times differ:
- Stripe: keys may be removed once they are at least 24 hours old, and the first answer is repeated for the same key, errors 500 included ([Stripe](https://docs.stripe.com/api/idempotent_requests)); its API v2 names 30 days ([Stripe v2](https://docs.stripe.com/api-v2-overview)).
- Adyen: at least 7 days ([Adyen](https://docs.adyen.com/development-resources/api-idempotency)).
- PayPal: its own pages name different times for different calls ([migration guide](https://developer.paypal.com/api/rest/integration/payments-api/v1-v2-migration)).

Read as search summaries on 2026-12-25, not tested against any provider. So every connector has to state its provider's time, and **after it AIF must not count on the provider**: a retry then needs a person, also for P2.

**AIF still does not promise exactly-once payments.** Nobody between an agent and a provider can.

## What changes for an existing installation
- **Database:** a new table and index (migration 12). Old migrations and the audit are not touched. Finished executions are kept only 24 hours today, so AIF remembers from the day of the change; earlier payments are unknown to it, and the start message says so.
- **Unknown outcomes** that are open at the move are taken over with all their arguments as identity. They keep blocking.
- **Request ids:** old entries keep their meaning. A new request is looked up under the agent first and then in the old entries, so that no old request can run again.
- **Provider keys** change for new operations only. An operation that is open keeps its old key.
- **Agents** that really repeat an identical payment on purpose now wait for a person. This is the visible cost.
- **Back:** the older version refuses the newer database, as today.
- **Speed:** one more indexed read and one write per payment or deletion; reading is not affected. To be measured against criterion 13.

## Tests before it may be merged
1. The 14 cases of the probe become tests, on memory and SQLite, also with eight processes; N1 to N5 and S2 with the result wanted here.
2. Each rule is broken on purpose, and a test must fail: scope, note, occurrence, key after settling, id per agent.
3. A crash between each two steps; a restart; the move from today's database with an open unknown outcome.
4. Legitimate work: different invoices, a certain refusal and a new try, a repeat approved by a person.
5. Latency before and after.

## For the owner to decide
1. Repeats go to a person (proposed), or are refused outright?
2. 7 days as the default without a business reference?
3. Must a payment tool declare `identity` (stricter, existing tools stop until it is done), or is a warning enough (proposed for the first version)?
