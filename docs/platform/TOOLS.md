# Tools, contracts and sessions: what the owner has to say

Since 2026-12-23. AIF used to assume the harmless case when something was not said. Now it refuses.

## Tools

| You register | Say in addition | Otherwise |
|---|---|---|
| A tool with an address in its arguments (`url`, `webhook`, `callback`, `host` ...) | The field in `destinationField` or `urlFields`. AIF then holds it to the organization's list, for every kind of tool | Registration refused |
| Such a field that is only data, like a link in a note | The field in `notDestinations` | Registration refused |
| A tool of kind `network` or `export` whose arguments name no address | `fixedDestination`: the one place it sends to. It must be on the organization's list too | Registration refused |
| A `read` tool on a system of **your own** | `argumentsStayInside: true` | Its arguments count as leaving: personal data needs approval, organization terms are refused |
| A tool that pays or deletes | `operation`: which arguments say that two calls mean the same business event, like supplier and invoice (`IDEMPOTENCY.md`) | Every argument counts, for 7 days. A changed note hides a repeat; registration warns |
| A tool of a trusted system (`outputTrust: "TRUSTED_SYSTEM"`) | `trustedText`: the fields in which only you write sentences | Sentences in its answers count as written by a stranger, as in a customer's note; changes then wait for a person. Names, numbers and dates do not count |

Credentials in the arguments of a read are always refused.

**Credentials in pieces.** AIF remembers for a day the short, wordless pieces an agent has sent (encrypted, at most 60 calls) and stops the one that completes a known kind of credential, forwards or backwards. Earlier pieces have left by then. Pieces sent by different agents, disguised one by one or mixed with other codes are not recognized.

Setting `argumentsStayInside`, `notDestinations` or `trustedText`, dropping an address field, or changing `fixedDestination` on an existing tool loosens it. That needs a second administrator.

```json
{ "name": "set_callback", "kind": "write", "adapter": "crm", "params": { "url": "string" }, "urlFields": ["url"] }
```

## Contracts
A contract that describes its limit only in words (`objective`) lets the agent read, nothing else. Name `allowedTools` or `allowedKinds`, or give the session `scopeTools`. The answer to `POST /v1/sessions` carries a warning when both are missing.

## Sessions
What one session has read, the agent knows. Untrusted content, a suspected injection and a quarantine therefore count in **every** session of that agent that was open at the same time. For a clean start:

1. End the session: `POST /v1/sessions/<id>/end`.
2. End the others that were open with it.
3. Open a new one.

This does not empty the agent's own memory. If the agent program keeps running, restart it as well.

## Your own secret words and numbers
`PUT /v1/dlp-policy` takes two lists. AIF refuses them on the way out, hides them in results and in the audit, and the agent room removes them from requests to the model.

| List | Example | Finds |
|---|---|---|
| `terms` | `"project falcon"` | the words, in any case, also encoded |
| `patterns` | `"KD-######"` | the shape: `#` is a digit, `@` a letter, the rest stands for itself |

A shape needs 5 to 60 characters, at least three `#` or `@` and one fixed letter or digit. At most 50.

## Approvals
An agent does not need to know AIF's approval number. It repeats the same call after a person approved, and it runs once.

## Moving an existing installation
Nothing is changed for you. AIF checks stored tools at every call, so an old one stops with a reason instead of sending something unnoticed.

| Reason in the answer | What to do |
|---|---|
| `REPEAT_OF_COMPLETED` | It was done before. Approve it if it is meant; if two different payments look the same, name the field that tells them apart in `operation.identity` |
| `UNRESOLVED_EXECUTION` | Look in the provider's system and settle the first one. Approving does not help |
| `DESTINATION_UNDECLARED` | Register the tool again with the field from the table above |
| `DLP_PII_OUTBOUND` on a read | If the system is your own: `argumentsStayInside: true`, with a second administrator |
| `INTENT_CONTRACT_UNLIMITED` | Add `allowedTools` to the contract |
| `INJECTION_SUSPECTED` or `TAINTED_STATE_CHANGE`, naming another session | End that session, then open a new one |

## What AIF cannot know
A field with an ordinary name can hold an address in a form AIF does not recognize, such as `evil.example` in `text`. AIF recognizes address-like names and whole web addresses. The person who registers a tool must know what it does.
