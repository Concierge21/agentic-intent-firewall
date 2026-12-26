# One intention, one effect: payments and other high-impact actions

2026-12-26, second version. **On public `main` since 2026-12-26 (`1b5feb4`)**, class High (`CHANGE_GOVERNANCE.md`), approved by the owner for development. Not for production: no real provider was tried and nobody but the author has reviewed it.
The owner rejected three defaults of the first version (branch `payments/one-intention`): forgetting after 7 days, a 24-hour window for older payments, and only a warning when nobody says what identifies a payment. All three are gone.

## In short
- A payment tool says **what identifies a payment**. Without that it pays nothing.
- Finished payments are **remembered for ever**, in the whole organization. The same one again waits for a person who is shown the first one.
- A payment whose outcome is **unknown** holds every payment that is, or could be, the same, for every agent. **No approval opens that hold.** Only evidence does.
- The history survives a restart, a backup, a restore and a recovery. If AIF cannot be sure that it is complete, nothing is paid until a person has compared it with the provider.

**AIF does not promise exactly-once payments.** Nobody between an agent and a provider can.

## 1. The identity contract
```json
{ "name": "pay_supplier", "kind": "financial", "adapter": "bank", "amountField": "amount",
  "params": { "supplier": "string", "invoice": "string", "amount": "number", "currency": "string", "note": "string" },
  "required": ["supplier", "invoice", "amount", "currency"],
  "operation": { "identity": ["supplier", "invoice"], "reference": ["invoice"], "currency": "currency" } }
```

| Field | Meaning |
|---|---|
| `identity` | Who is paid, and under which reference. Required arguments, texts or numbers |
| `reference` | Which of them is the invoice, order or case number. `"none"` when there is none: then receiver, amount and currency identify the payment, and every further one like it waits for a person |
| `currency` | The argument with the currency, or a fixed code such as `"EUR"` |
| `group` | Optional. Payment tools are compared with each other. A group name keeps tools apart that never pay the same thing. Registration warns about it |
| `similar` | Optional, `"ask"`: also ask a person when the same receiver gets the same amount under another reference. For mistyped invoice numbers. It holds legitimate payments too, so it is off |

Refused at registration, with the reason: no contract; free text (note, memo, description) as identity; something new with every try (request id, time, attempt); an argument that may be left out; a currency argument that is not named; no word about the reference.
Making AIF recognize fewer repeats needs a second administrator. **A new contract does not make AIF forget:** earlier payments are filed again under it.

Any other tool that changes something may have a contract too. Deletions without one are compared by all their arguments, with a warning.

## 2. No identity, no payment
| Answer | When |
|---|---|
| Registration refused (`INVALID`) | The contract is missing or wrong. The text says what is missing and how to write it |
| `PAYMENT_IDENTITY_MISSING` | A payment tool stored by an older version has none. Also for an authorization from before |
| `PAYMENT_IDENTITY_INCOMPLETE` | This call has an empty or made-up reference ("n/a", "TBD", "0"), receiver, amount or currency |

All three are refusals. A person cannot approve them away. Reading is not affected.

## 3. What counts as the same
| Earlier payment | Answer |
|---|---|
| Same receiver and reference | `REPEAT_OF_COMPLETED`; with another amount or currency `REPEAT_WITH_CHANGES` |
| The same, written differently ("INV-0017", "inv 17"), or paid with another tool | `POSSIBLE_REPEAT` |
| One reference is the other with something added ("INV-17", "INV-17 (2)"), same receiver and amount | `POSSIBLE_REPEAT` |
| Same receiver, amount and numbers in the reference | `POSSIBLE_REPEAT` |
| Same reference and amount, another receiver | `POSSIBLE_REPEAT` |
| Same receiver and amount, one of the two without a reference | `POSSIBLE_REPEAT` |
| Same amount, and AIF no longer knows what the earlier one was | `POSSIBLE_REPEAT` |
| Same receiver, another invoice, also with the same amount | **not held**: goes through as before |

All except the last wait for a person. The approver sees each earlier payment: when, state, execution, tool, agent, approval, the identifying fields, the amount, why it is shown, and the evidence (what the provider answered, or who settled it and by what). At most ten are written out and the rest are counted.
The approval belongs to exactly these earlier payments. If one more is made or settled meanwhile, it no longer fits. While it waits, nothing is sent. The agent learns that there is an earlier one, not whose.

## 4. Unknown outcomes
A lost answer, a crash or a time limit during a payment gives `UNKNOWN`. From then on:

1. Every payment in the table above is **refused** for every agent (`UNRESOLVED_EXECUTION`), also with an approval given earlier or later.
2. No timer releases it. AIF does not try again by itself.
3. A person with `execution:resolve` and a second factor settles it with **evidence**: where they looked (`provider-dashboard`, `provider-api`, `provider-support`, `bank-statement`, `other-record`), the number of the entry or statement, and when. A note alone is refused.
4. "Not paid" counts only if they looked at least five minutes after the payment was sent. Before that it may still be under way.
5. After "not paid", the same payment goes out with **the same provider key**. If it was paid after all, a provider with keys recognizes it.
6. When the provider may have forgotten the key, the old "not paid" is not enough (`RECONCILE_AGAIN`): somebody has to look again, and then a person decides (`RETRY_UNPROTECTED`). With other details the old key does not fit: a person decides (`RETRY_CHANGED`).
7. A provider's answer that arrives after "not paid" turns the record into "paid" and raises an incident.

**AIF cannot check the evidence.** It checks that somebody named a place, a number and a time, and records who. A person who invents them can release a hold.

**The key:** `H(organization, tool, identity, occurrence, attempt)`. It is derived, so an older copy of the database gives the same payment the same key. The connector says how long its provider keeps keys (`keyLifetimeMs`); if it does not, AIF counts on 24 hours, less five minutes.

**Request ids belong to one agent.** An id that another agent used gets a second name inside AIF. Nobody can take over or block another agent's request with it. An agent's own text is never used as the provider's key for a payment.

## 5. Where the history lives
| Event | What happens |
|---|---|
| Clearing old executions away | Payments stay. The database refuses to delete or rewrite them |
| Restart, crash | What was under way becomes `UNKNOWN` |
| Backup and restore | Every payment is also written, before it is sent, to a second file outside the database (the anchor). After a restore AIF takes over what the backup does not know. What was under way becomes `UNKNOWN` |
| Restore without that file, or with a damaged or older one | A **history gap** for each organization. Nothing is paid (`PAYMENT_HISTORY_GAP`) until a person has compared with the provider and closes it with evidence |
| A payment made outside AIF, or lost | `POST /v1/payments` writes it down, with evidence |

| Call | For |
|---|---|
| `GET /v1/operations` | the history with all evidence |
| `POST /v1/executions/:id/resolve` | settle an unknown one; for payments with `evidence` |
| `POST /v1/operations/:id/review` | look again at something settled as "not paid" |
| `POST /v1/payments` | write down a payment AIF does not know |
| `GET /v1/payments/history-gaps`, `POST .../:id/close` | see and close gaps |

```json
{ "outcome": "FAILED", "note": "not in the list of payments",
  "evidence": { "source": "provider-dashboard", "reference": "export 2026-12-26, page 3", "checkedAt": 1798243200000 } }
```

## 6. Threats
| Threat | Answer | Remains |
|---|---|---|
| A confused or restarted agent asks again under a new key | 3, 4 | it can still ask a person |
| A hostile text makes the agent pay again under another spelling | 3 | **an invented reference that resembles nothing** is another payment. Limits, listed receivers and approvals have to catch it |
| A mistyped invoice number | `similar: "ask"` | off by default |
| Two agents or two processes at once | one transaction, and a unique index behind it | two AIF installations with separate databases |
| 50 split into 25 and 25 under two references | not a repeat; contract and daily limits | an owner who sets none |
| An agent holds others up on purpose | only with a payment it may make itself; an unused authorization ends after 30 seconds | while its outcome is unknown, similar payments wait for a person |
| A wrong decision by a person | the same provider key | providers without keys, or after their time |
| Somebody deletes the outside file | history gap, nothing is paid | whoever closes the gap has to compare honestly |
| Database **and** outside file set back together to an older state | not recognized | keep the file on another disk; copies of the whole computer are no safe restore |
| Somebody who may write both files | can forge history | operating system rights; the boundary on Linux |

## 7. What the provider decides
| Class | With these rules | Not possible |
|---|---|---|
| P1, P2 (keys) | duplicates stopped twice, by AIF and by the provider | after the key expires only AIF is left |
| P3 (can be asked) | asking can settle an unknown one as paid | proof that something did *not* happen |
| P4 (nothing) | a person decides every retry | anything after a wrong decision |

Published times differ: Stripe at least 24 hours ([1](https://docs.stripe.com/api/idempotent_requests)), 30 days in its API v2 ([2](https://docs.stripe.com/api-v2-overview)); Adyen at least 7 days ([3](https://docs.adyen.com/development-resources/api-idempotency)); PayPal names different times for different calls ([4](https://developer.paypal.com/api/rest/integration/payments-api/v1-v2-migration)). Read as search summaries on 2026-12-25. **Not tested against any provider.**

## 8. Moving an existing installation
1. **Stop every AIF process first.** Make a backup.
2. **Existing payment tools stop paying** until each is registered again with a contract. This is intended.
3. Database step 12 adds tables and changes no old one. It takes over everything the old version still has: its executions, and for cleared ones what the audit and the journal say. Where only the amount is left, payments of the same amount wait for a person until the details are known.
   It takes about 2 seconds for 100,000 old payments. Registering a contract files the old payments of that tool once more, about 0.2 seconds for 1,000; AIF does nothing else meanwhile. (One computer, 2026-12-26.)
4. Payments that are in none of these are unknown to AIF. Write important ones down with `POST /v1/payments`.
5. Approvals that were open for payments are void. Ask again.
6. Programs that settle unknown payments must send `evidence`.
7. The older version refuses the newer database. The way back is the backup, **and then payments made since are unknown to the old version**.
8. A database that ran the first version of step 12 (branch `payments/one-intention`, never on `main`) is refused.

## 9. How it was tested
Evidence, numbers and skipped tests: `verification/PAYMENTS-2026-12-26.md`. Tests: `test/security/operations.test.ts`, `test/sqlite/operations.test.ts`, `test/http/operations.test.ts`. Each rule broken on purpose: `verification/mutants/operations.json`. Cases with an invented provider that keeps its own record: `audit/2026-12-26-payments/probe.ts`; before the repair: `audit/2026-12-25-idempotency/probe.ts`.

**Not tested:** a real provider, several computers, Windows, Mac, anybody but the author.
