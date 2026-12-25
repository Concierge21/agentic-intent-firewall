# One intention, one effect: payments and other high-impact actions

2026-12-25. **Built and tested on branch `payments/one-intention`, not merged.** Class High (`CHANGE_GOVERNANCE.md`): the owner decides before enforcement changes.
The first version of this page was the proposal. The table below is what the version before does (`audit/2026-12-25-idempotency/probe.ts`: the real engine, an invented provider that keeps its own record of payments, one computer).

## The answer in short
AIF made sure that one **request** has at most one effect. It did not make sure that one **intention** has at most one effect.
An agent that asked again under a new key paid twice, and nobody was asked. An AI agent does exactly that when it forgets, restarts or believes the first try failed.

AIF does not simply block "the same payment again". Paying the same customer the same amount twice can be right, and the two calls look identical. So the owner says
what makes an operation the same one, and **a repeat goes to a person who is shown the first one**.

## What happened before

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

Memory and SQLite behaved the same. What limited the damage, and still does: amount caps, the daily limit, `maxTotalAmount` and `maxActionsPerTool` in the contract, and
the MCP gateway, which gives an identical call in the same session the same id unless the client sends its own.

## The rules
Code: `src/operations.ts` (rules), `src/gateway.ts` (check, claim), `src/executions.ts` and `src/sqlite/stores.ts` (records).

**1. The owner says what makes an operation the same.** A payment or deletion names its identifying arguments:
```json
"operation": { "identity": ["supplier", "invoice"], "scope": "organization", "remember": "always" }
```
- `identity`: required arguments that mean the same business event. Free text such as a note does not belong in it. A business reference (invoice, order, case number) is best. Capitals, spaces, invisible characters and wide letters make no difference.
- `scope`: who is compared. `organization` (default) covers every agent. `agent` compares only an agent's own calls. The proposal said `workspace`; in AIF that is the place an agent runs in, and two rooms can hold agents that pay the same invoice, so it is written down but does not separate them.
- `remember`: how long a finished one counts: `"always"`, or 1 to 3650 days. Default 7 days.
- Without a declaration AIF compares every argument. That does not recognize a changed note or amount, so registration answers with a warning, also in the audit.
- Any other tool that changes something, for example one that sends letters, may declare an operation too.
- Recognizing fewer repeats than before (more identifying fields, `agent`, a shorter time, no declaration) needs a second administrator. **A changed declaration does not make AIF forget:** records are also looked up under every rule the tool had before.

**2. A finished operation is never repeated silently.** The same identity within `remember` gives `REQUIRE_APPROVAL` with `REPEAT_OF_COMPLETED`, not a block. The approver sees which agent, when, for how much and the execution number. The approval is bound to exactly that earlier one: it cannot be used for a third time, and an approval given before the first one was carried out does not cover a repeat.

**3. An unfinished operation blocks everyone in scope.** While one is authorized, running or `UNKNOWN`, the same identity is refused for every agent there, also when free text or the amount differs. An approval does not override this; only settling the first one does. Another agent learns that the operation is open, not whose it is.

**4. The provider key follows the operation, not the request.**
`key = H(organization, tool, identity, scope, occurrence, attempt)`

| What happened | Next key | Who decides |
|---|---|---|
| nothing was sent | the same | AIF |
| the provider certainly refused | new attempt: some providers repeat their first answer for the same key | AIF |
| answer lost, a person settled it as "not paid", same details | **the same**: if it was paid after all, the provider recognizes it (N5) | AIF, while the provider is known to keep the key; otherwise a person (`RETRY_UNPROTECTED`) |
| the same, but with another amount or note | new attempt: the old key belongs to the old details | a person (`RETRY_CHANGED`) |
| a person approved a second time | new occurrence | a person |

How long a provider keeps a key is said by the connector (`keyLifetimeMs`). Unsaid, AIF counts on 24 hours. The key is derived, not random: an older copy of the database that has forgotten a payment still gives the provider the same key for it.

**5. Request ids belong to the agent.** An id that another agent used first gets a second name for this agent (`ag.` and a fingerprint) in the journal. No old entry is touched. That closes S2.

**6. What each record holds:** organization, workspace (the place of the agent), agent, session, tool, identity hash and rule, occurrence, attempt, details hash, amount, execution, request, approval, contract version, provider key, state and times. Records are never deleted and cannot be rewritten; the database refuses it. *Who may reuse the answer* stays narrow (same agent, same request). *What counts as the same* is wide. The two must not be mixed up.
The stored answer is given again only while today's rules would not block the call; otherwise AIF says that it was carried out and withholds the answer. Limits the call itself used up do not count. `GET /v1/agent/requests/:id` gives the state, not the answer: for that, send the identical request.

**7. Unknown stays unknown.** No timer turns it into "failed". No automatic second try. Asking the provider may settle it as paid; "not found" never settles it as not paid. If the provider's answer arrives after a person said "not paid", the record becomes "paid", and another one is a repeat.

Everything is decided inside the transaction that claims the approval, the limit and the token, so that two processes cannot both pass. If something changed between the check and the claim, nothing is authorized (`OPERATION_CHANGED`). A unique database index on the open operation is the second line.

## Threats

| Threat | Answer | Remains |
|---|---|---|
| A confused or restarted agent asks again under a new key | 2, 3 | it can still ask a person |
| A hostile text makes the agent repeat a payment | 2; taint already asks a person | a person who approves without reading |
| A changed note or spelling hides the repeat | `identity` | wrong or missing declarations; "INV-1" and "INV 1" are different texts; two tools that do the same are two operations |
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
- **Database:** migration 12, two new tables. Old migrations, the journal and the audit are not touched.
- **What is still in the ledger is taken over**, compared by all its arguments and for every agent: outcomes that are open or unknown, what was paid in the last 24 hours, and what a person settled as "not paid". **Older payments are unknown to AIF.** Before the move, settle what is unknown, and let payments wait for approval for a while (`remember` cannot reach back).
- **Request ids:** old entries keep their meaning, so that no old request can run again.
- **Provider keys** change for new operations only. What was taken over keeps its old key.
- **Agents** that really repeat an identical payment on purpose now wait for a person. This is the visible cost.
- **Back:** the older version refuses the newer database, as today.
- **Speed:** a payment takes about 0.2 ms longer (median 4.5 to 4.7 ms, three runs each, alternating), also with 200,000 earlier ones. Reading and the mixed load do not change measurably. `bench/payments.ts`. Criterion 13 stays FAIL.

## How it was tested
`test/security/operations.test.ts` (memory and SQLite), `test/sqlite/operations.test.ts` (eight processes, crashes, the move), `test/http/operations.test.ts`.

1. The 14 cases, with N1 to N5 and S2 as wanted here; eight agents in eight processes. The same probe again: `audit/2026-12-25-idempotency/after.json`. N4 is held only with a declared identity, and L3 waits for a person, as intended.
2. Each rule broken on purpose: `verification/mutants/operations.json`, 36 of 36 noticed.
3. Killed between authorization and payment, killed while paying, a failure between the two records, a restart; the move of a database that the previous version really wrote.
4. Legitimate work: other invoices and customers, a certain refusal and a new try, a repeat a person means.

**Changed tests, for the owner to look at.** Two said the opposite and were rewritten: "a later identical payment is a legitimate new operation" now waits for a person, and another agent's request id is no longer refused for the id but for what it does. Four repeated an identical payment only as a shortcut and now use different amounts. Two that switch off a rule to test the next one now switch this one off too. One, with several processes, accepts one more reason for the refusal (`OPERATION_CHANGED`); it still demands exactly one payment. Migration lists got one more number.

**Not tested:** a real provider, several computers, anybody but the author.

## For the owner to decide
Built with the values proposed before. Each can be changed before the merge:
1. Repeats go to a person. (Stricter: refuse them outright.)
2. 7 days as the default without a business reference.
3. A payment tool without `identity` gives a warning. (Stricter: refuse the registration.)
