# NTF-1: what leaves AIF as a notice

2026-12-27, branch `security/2026-12-27-ntf1-webhook-isolation`, from public `main` `18b1e07`. Written and tested by the author of the code. **Nobody else has examined it.** Simulated provider and invented data only; no real webhook was called. Status: **PARTIAL**, see the end.

## 1. The leak, and how to see it

`node --no-warnings audit/2026-12-27-ntf1/probe-before.ts <folder of a checkout>` runs the real engine. On `18b1e07`:

| Case | In the webhook | In the hands of a notifier written by somebody else |
|---|---|---|
| ordinary approval | nothing | customer number, amount |
| contract asks a person: amount above its limit | **amount** | customer number, amount |
| contract asks a person: other destination | **destination** | destination, text of the e-mail |
| contract asks a person: other customer | **customer number** | customer number |
| alert of the Host Manager, any text or field put in its queue | **everything** | - |

For a repeat of a payment a person had written down, the webhook could also show the first letters of the earlier receiver. On this branch the same program finds nothing in any case.

## 2. Cause

It was larger than the finding said. AIF gave the notifier its **whole internal approval**: arguments, reasons, earlier payments. Every notifier had to choose for itself what to send. The webhook left out the arguments but sent the reasons, and reasons repeat values. Shortening a text to 120 characters is no protection. In addition the free text of a notifier (also the message of an error) went into the audit, a notifier received the notices of **every** organization, and the Host Manager and the internal agents each had a way out of their own.

## 3. Who may try what

| Attacker | Wants | Answer |
|---|---|---|
| Whoever reads the webhook, or its log | payment and customer data | there is no field that could hold it |
| An agent, or a text it was led by | send a message out through arguments, tool name, reasons, notice code | only values from closed lists leave |
| A channel written by somebody else | send the event | it never gets the event |
| Another organization | hear of this one | a channel belongs to one organization; checked twice |
| Whoever has a notice, or changes or repeats one | approve or pay | a notice is no permission; signature over every byte; one id for all tries |
| A broken or very slow channel | stop or change an approval | recorded as not delivered; the approval stays as it is |

Not covered: a channel is code inside the same program and is not locked in. One that is malicious could reach other things there, with or without a notice.

## 4. Before and after

```
before   engine -- whole approval --> any notifier -- its own choice --> outside
after    engine --> boundary: classify, build anew, check, release --> channel: check again --> outside
                        | unclear: nothing is sent, audit "notification.refused" with a code
```

`src/notification-boundary.ts` is the only place that makes a notice. It does not clean anything. It builds a new object, field by field, and every field accepts only a constant, a word from a fixed list, a number AIF drew itself, or a time. The bytes are checked when released and again before the webhook sends them. A released notice is frozen and registered; a copy is refused. **No setting allows more**, so the default "deny" has no exception today.

## 5. What a notice contains (version 1)

| Field | Values |
|---|---|
| `v` | 1 |
| `id` | `ntf_` and 32 random hex digits; the same for every try |
| `event` | `approval.requested` |
| `workflow` | the approval's random number, `apr_` and 16 hex digits: where to look in AIF |
| `status`, `approvalRequired` | `PENDING`, `true` |
| `at`, `expiresAt` | times in this century |
| `category` | read, write, financial, destructive, export, disclose, network |
| `risk` | LOW, MEDIUM, HIGH, CRITICAL |
| `details` | one fixed sentence: sign in to AIF; this notice approves nothing |

Exactly these fields, at most 1,024 bytes. All fields of an approval are sorted into *sent*, *decides but is not sent* and *never leaves* (`APPROVAL_FIELDS`, `SUMMARY_FIELDS`). Never: agent, session, user, **name of the tool**, arguments, reasons, impact, earlier payment, fingerprints, decision, signature. The compiler asks for a new field to be sorted; at run time an unsorted one means that nothing is sent. The name of the organization is not sent either.

Host Manager: 9 kinds of alert with 12 fixed sentences, checked when sent, so an old or changed one in the queue is dropped. Internal agents: 3 codes; another word stays in their journal.

## 6. The ways that lead to a notice

| Event | Notice |
|---|---|
| Approval needed: policy, risk, contract deviation, repeated, changed or similar payment, payment written down by a person, changed amount after an unknown outcome | yes, through the boundary |
| The same request again while it waits | yes, a new `id`, the same `workflow` |
| Same payment while the outcome is unknown | none: it is refused, nobody can approve it |
| Decided, expired, withdrawn, executed; outcome settled; reconciliation; recovery | none, as before |
| Retry of a delivery | the same bytes |
| Error while making a notice | none; audit `notification.refused` with one of 7 codes, never the value or the field's name |
| Alerts of the Host Manager, notices of internal agents | yes, through the boundary |
| A channel added later | gets only the finished notice; a test fails until it is looked at |

**Decision to know about:** the webhook does not say when an approval was approved, rejected or expired. The approver sees that after signing in, and `expiresAt` is in the notice. Sending decisions would be a new way out, and nothing needs it.

## 7. Tests

`test/security/ntf1.test.ts`, 28 tests; 10 repeats in a row without a failure. The expected form is written down in the test by hand and does not use the schema of the program. "Attack" means nothing unsafe leaves; "legitimate" means the right notice does leave.

| Group | Attack | Legitimate |
|---|---|---|
| 1. Values | 29 values (amounts, names, invoice, customer, phone, e-mail, account, key, token, Arabic, Chinese, invisible characters, wide digits, URL, Base64, JSON, escapes, line break, 200,000 characters, ...) in every field, also in pieces and cut off; the same through the engine, in memory and SQLite | the same notice leaves each time; at least 30 approvals announced; all 28 pairs of category and risk |
| 2. Ways | 4 contract deviations, 5 kinds of repeats, unknown outcome, decisions | the approver sees the reasons and each state in AIF |
| 3. In doubt | 8 broken or unknown approvals, 26 changed notices | the approval then works without a notice; the next one is announced |
| 4. Channels | raw event, copies, changed notices, 8 bad answers and errors, one that never answers, bad addresses | a real channel gets and sends it |
| 5. Organizations | A does not hear of B, also not when the channel renames itself | each hears of its own |
| 6. No permission | notice, signature and secret used to sign in and approve, other organization, wrong role, changed and repeated notices, 40 at once | the approver approves; every approval announced once per request |
| 7. Other ways | alerts and agents' notices with other text, fields, codes | all 12 sentences, all 3 codes |
| 8. Around it | the source: one place calls channels; every file that opens connections is on a list | control of the search itself |

Older tests changed: the notifier now needs `orgId`; two tests used invented numbers or alerts that the boundary refuses, and use valid ones; the check of C11 now demands the new, narrower form. No expectation became looser.

The attack suite found one mistake in the new code before it was committed: an answer of a channel that breaks when it is read carried its error message past the boundary. Repaired.

Complete runs on commit `281ce57`, each in a fresh clone with `npm ci`:

| Run | Result |
|---|---|
| Administrator (root), with boundary and payments | 997 of 997, none skipped |
| Ordinary user | 985 passed, 12 skipped (they need root and pass in the run above) |
| SQLite once more / dashboard / examples / build and types | 68 of 68 / 29 of 29 / 4 of 4 / passed |
| GitHub, [run 52085961631](https://github.com/Concierge21/agentic-intent-firewall/actions/runs/52085961631) | root passed, **ordinary user failed** in one test |

The failure on GitHub was no leak. A test tried times until the signature contained `450`; about once in 100 runs the time contained it itself (TST-3, also on `main`). Now the key is changed and not the time: 100 repeats without a failure. The commit after `281ce57` changes only tests and documents, not `src/`. All complete runs are repeated on it; those results and the run on GitHub are named in the report to the owner, because a commit cannot contain its own result.

## 8. Sabotage

`verification/mutants/ntf1.json`: 62 sabotages, **62 noticed**. They cover the list of allowed fields, writing out the raw event, reasons, amounts, earlier payments, tool names and coded arguments, every single check, the last gate, organizations, channels, ways around the boundary, webhook, Host Manager and internal agents. In the first run 59 were noticed. One showed a missing test (the channel must not even be called), one a test that was too loose, one changed nothing and was replaced. Two more had been noticed only because the file no longer ran; both were corrected and repeated.

Two of the 62 are noticed **only by a test that reads the source** (C2, C3): each check of the bytes is backed by the others, so without it nothing changes that one could see from outside.

`notice-exposure.json` was fitted to the new notice: 18 of 18. The former set is kept in `verification/mutants/retired/`.

All 25 sets of the repository were run: 642 sabotages, 640 noticed. The two others were known before and are protected twice (AR11, DD49). In the first round the disk was full of test folders from the author's own runs; every set from there on was repeated completely with free space. AA11 had survived in that round by a gap in a test, older than this work (TST-4); it is noticed now.

## 9. Speed

`audit/2026-12-27-ntf1/measure.ts`, one computer with 4 processors, webhook answered inside the program, three runs of both versions, range of the runs:

| | `18b1e07` | this branch |
|---|---|---|
| Request until "waiting for a person", with webhook, median | 0.47 to 0.49 ms | 0.52 to 0.53 ms |
| the same, 95 % | 0.60 to 0.80 ms | 0.68 to 0.79 ms |
| the same without a channel, median | 0.50 to 0.51 ms | 0.50 to 0.51 ms |
| One notice alone, median | 0.004 ms | 0.011 ms |
| of it: classify, build, check, release | - | 0.006 ms |
| of it: one check of the bytes (done twice) | - | 0.002 ms |
| Refuse an unknown field | - | 0.003 ms |
| Webhook down, 4 tries with short waits | 352 to 353 ms | 357 to 397 ms |
| 25 requests at once, webhook takes 5 ms | 21 to 24 ms | 21 to 35 ms |
| Size of a notice | 199 bytes (longer with longer reasons) | 315 bytes |
| Memory still held after 50,000 more notices | 7.8 MB | 7.8 MB |

A notice costs about 0.007 ms more. The differences in the whole request are of the size by which the runs differ. **Criterion 13 is not touched by this and stays FAIL.**

## 10. What remains

- A notice shows **that** something waits, when, how often, of which category and risk. Who reads it learns, for example, that a payment with high risk waits.
- The address and the secret of the webhook are the owner's responsibility. Whoever has the secret can forge notices; they give no permission, but can mislead.
- The receiver has to check the signature and drop repeated `id`s. AIF cannot see whether it does.
- The request waits for the channel, at most 20 seconds. A slow webhook makes the agent wait; it does not change the decision.
- An agent can cause many notices by many requests; only the agent's request limits hold that back.
- A channel is trusted code in the same program (section 3).
- The test for new ways out reads the source for known words. Code that opens a connection in another way is not found by it.
- Other leaks of the audit and other findings are not touched: ORG-1, AUD-9, AUD-11, IDM-11, IDM-12, CTX-3 stay open.

## 11. When you change over

No database change; 12 migrations as before. The approvals and the audit stay readable. **Own notifiers have to be changed:**

- `orgId` is required, one channel per organization. Without it AIF does not start.
- `notify` receives `{ id, body }` and not the approval; send `body` as it is. The answer is `{ delivered, code, httpStatus?, attempts? }` and no free text.
- Receivers of the webhook get version 1 of section 5. `type`, `approvalId`, `orgId`, `agentId`, `tool` and `reasons` are gone; `approvalId` is now `workflow`.
- The address has to be https, or http on the same computer, without a password in it.
- Alerts of the Host Manager have a new field `v`; two sentences lost their numbers. Alerts with the old sentences that still wait are dropped once.

## 12. Until it counts as closed

1. A person who did not write it examines the boundary and tries to get data out, with this file as a start.
2. The owner approves it for `main`.
3. Somebody tries it with a real receiver of webhooks.

Until then: NTF-1 stays **PARTIAL**. Leave `onDeviation` at `BLOCK` and do not connect a webhook in production.

## 13. Added on 2026-12-28

The text above is left as it was written on 2026-12-27. What has changed or was wrong:

- **Section 1 and 12:** the repair is on public `main` since 2026-12-27 (`5194f58`), by the owner's order and for development only. NTF-1 stays PARTIAL.
- **Section 3, wrong:** "An agent ... send a message out ... only values from closed lists leave". The values are closed, but their choice, time and number can carry a message (NTF-R06, open). A channel that is hostile can read more than the notice (NTF-ARCH-1, open).
- **Section 7:** a separate AI model reviewed the repair and answered PARTIALLY VERIFIED: `verification/ntf1-review-2026-12-27/`. No human did.
- **Section 8:** C2 can be tested while the program runs, by a `toJSON` on `Object.prototype`. There is still no such test (NTF-R14).
- **Section 10:** the source is no longer searched for words; the connections are listed and refused while the program runs. This and the other repairs stand in branch `security/2026-12-28-ntf1-remediation`: `NTF1_REMEDIATION_REPORT.md`.
