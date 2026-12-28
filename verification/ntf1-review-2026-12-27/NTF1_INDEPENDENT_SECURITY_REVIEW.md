# NTF-1: security review of the notification boundary

Date: 2026-12-27. Target: public `Concierge21/agentic-intent-firewall`, branch `main`, commit `5194f58fc42faa9be7bfc9f2e0d7444b21bb03ff`.

## 1. Verdict

**PARTIALLY VERIFIED.**

- **No leak of AIF data through a notice was found** on the target, on any notification path that I ran. The old leaks do happen on the parent commit and do not happen on the target.
- Not "VERIFIED — REVIEWED", because:
  1. "All notices go through the boundary" is true for the code of today, but only by convention. A text search in one test guards it. Extra sends that I added as sabotage were not noticed (NTF-R02).
  2. Several protections around delivery have no test (NTF-R01).
  3. Destination rules, audit record and availability hold only in part.
  4. Some things were not tested (section 12): a real receiver, DNS rebinding, every Host Manager trigger on the wire.

This verdict is about NTF-1 only. It does not say that AIF is ready for production. The NTF-1 acceptance item should stay PARTIAL. I changed no acceptance criterion.

## 2. Reviewer independence

**INDEPENDENT THIRD-PARTY REVIEW: NOT ACHIEVED.**

- Reviewer: a separate AI reviewer agent, started by the implementation author's session, with a different model configuration. No human.
- What separation existed: a new context without the author's conclusions, no part in the implementation, the owner's mission file as the order, a fresh clone, and all findings from my own runs.
- What did not exist: I was started and instructed by the author's session. The author's session prepared the folders, gave practical hints and named some known sabotage survivors. It will also write the chat report from these files. It must not change these files; the SHA-256 values in the manifest let the owner check that.
- A human reviewer is still needed if the owner requires third-party review.

## 3. Baseline

| Item | Value |
|---|---|
| Repository | https://github.com/Concierge21/agentic-intent-firewall |
| Branch / HEAD | `main` / `5194f58fc42faa9be7bfc9f2e0d7444b21bb03ff` |
| Public `main` (api.github.com) | the same SHA |
| Working tree at start and end | clean (`target/`, `parent/`, `disposable/`) |
| Parents | `281ce57` < `db8d4a0` < `18b1e07` (last commit before the repair) |
| Diff `18b1e07..5194f58` | 28 files, +1454 / -103; program code in `approvals.ts`, `gateway.ts`, `host/manager.ts`, `host/queue.ts`, `index.ts`, `notification-boundary.ts` (new), `notifier.ts`, `ops/broker.ts` |
| GitHub CI for the target | run 52157373529: "Ordinary user" success, "Root, with the boundary tests" success (`evidence/ci-jobs.txt`; logs not read) |
| Environment | Linux 6.18, Node 22.24.0, 4 CPUs, user root |

The private repository was not accessed. No tracked file was changed in `target/` or `parent/`. Sabotage was done only in `disposable/`, and each file was restored from its saved copy.

## 4. Threat model

| Attacker | What they control | What they want |
|---|---|---|
| Reader of a webhook or its log | the receiver | payment, customer or internal data |
| Agent, or text that leads it | tool calls and arguments | send data out through a notice |
| Hostile or broken channel | code of a `Notifier`, its answers | see more, break AIF, hide failures |
| Hostile receiver | HTTP answers | exhaust, redirect |
| Other organization | its own requests | see or disturb another organization |
| Local writer of state files | `queue.db` | put text on the wire |

Operators who set the webhook address and install channel code are trusted.

## 5. The original failure

Reproduced on `18b1e07` with the real engine (`evidence/exp1-paths-parent.log`, `exp16-original-parent.log`, `author-probe-parent.log`):

- A custom notifier got the whole approval: customer number, amount, supplier, payment note, a password-like string, approval reason.
- The webhook carried customer number, amount and destination for contract deviations, and tool name and policy text for ordinary and repeated payments.
- One webhook got the request of another organization.
- A Host Manager alert carried any field that stood in its queue.
- Internal agent codes such as `KD731904_OWES_48213` left through `onNotify`.
- The start of the receiver of a hand-entered payment (`Qui`) appeared only with a tool name of 1 or 2 letters and a receiver field of 1 letter. This part of the old finding is real but narrow.

On the target the same scripts show none of these.

## 6. Data flow and paths

| Source | Made by | What survives | Destination | Organization | Failure |
|---|---|---|---|---|---|
| Approval needed (ordinary, deviation, repeated, changed, similar, hand-entered, after unknown outcome, same request again) | `gateway.commit` -> `NotificationBoundary.approvalRequested` -> `releaseApproval` | 11 fields: version, random notice id, event, approval id, PENDING, true, time, expiry, category, risk, fixed sentence | the one channel of `approval.orgId` | map fixed at start; `openNotice` checks again in the webhook | code in audit; approval unchanged |
| Delivery retry | `WebhookNotifier.notify` | the same bytes | the same URL | same object | only `HTTP_STATUS` / `TIMEOUT` / `NETWORK` |
| Host Manager alert | `manager.alert` -> queue -> `sendAlert` -> `releaseHostAlert` | version, delivery id, type and text from a list of 9 and 12, time | `alerts.webhookUrl` at send time | none (one owner) | refused: dropped; other: back-off |
| Internal agents | `broker.notify_administrators` -> `releaseOpsNotice` | role, code (3), severity (3) | in-process `onNotify` | none (operations) | journal |

`approvals.create` is called in one place, and only `commit` calls the boundary. HTTP, MCP and engine socket all use `fw.submit`, so they use the same path (read in source, not each run end to end). I searched `src/` for HTTP, socket, process, console and notifier calls. Other outbound code (adapters, connector host, agent room filter, probes, lab) carries actions or health checks, not notices. No email or messaging adapter exists.

The boundary builds a new object field by field. Each field is checked against a closed set. It does not copy or clean. So data minimization holds by construction, not by pattern matching.

Note for context: the shipped server (`server-main.ts`) configures no approval notifier, and the package does not export `WebhookNotifier` (NTF-R12).

## 7. Invariants

Scenario IDs refer to `NTF1_ATTACK_MATRIX.md`. Reproduction: section 3 of `NTF1_REVIEW_HANDOFF.md`.

| ID | Invariant | Scenarios | Expected -> actual | Result |
|---|---|---|---|---|
| INV-01 | Data minimization | A-01..04, F-01, F-02 | only permitted fields -> held; agent can signal through them | PASS |
| INV-02 | Closed schema | A-05..08 | no arbitrary object -> refused or ignored | PASS |
| INV-03 | No raw event leakage (boundary) | A-02, B-01..06 | channel gets `{id, body}` only -> held for honest channel code | PASS |
| INV-04 | Organization isolation | C-01..07 | own notices only -> delivery held; hostile in-process code can read others | PARTIAL |
| INV-05 | Mandatory enforcement | B-10..12 | all paths through boundary -> true today, not enforced | PARTIAL |
| INV-06 | Fail closed | A-05, C-03, C-04 | nothing sent in doubt -> held | PASS |
| INV-07 | Error containment (disclosure) | D-01..04, D-06 | no internal data in errors or audit -> held. (D-06 is a crash, not a leak) | PASS |
| INV-08 | Retry safety | B-07, E-01, E-07 | no new data, same organization -> held; retries continue after revocation | PASS |
| INV-09 | Destination security | G-01..06 | no bypass of restrictions -> redirects and TLS held; no private-address or DNS rules | PARTIAL |
| INV-10 | Audit integrity | E-02, E-05, E-06 | failures recorded truly -> three gaps | PARTIAL |
| INV-11 | Availability isolation | D-05, H-01..05 | no uncontrolled cross-organization impact -> engine held; no global limit; not all measured | PARTIAL |

## 8. Tests and sabotage

**8.1 Existing tests (run by me).** Type check: passed. NTF-1 related files: 80 of 80. Full suite `npm test`: **998 of 998**, none skipped, as root (`evidence/full-suite.log`). The NTF-1 tests run the real engine, inspect what the injected `fetch` receives, count attempts and have controls, so they cannot pass just because nothing was sent. Limit: they use an injected `fetch`, not a socket; my experiments used a socket.

**8.2 New runtime attacks:** the matrix, scripts in `evidence/scripts/`.

**8.3 Source analysis:** sections 6 and 9; matrix B-09, G-05, H-05.

**8.4 Sabotage.** 4 of the 25 sets of the repository:

| Set | Result |
|---|---|
| `ntf1.json` | 62 of 62 noticed |
| `notice-exposure.json` | 18 of 18 |
| `agent-isolation.json` | 20 of 21; AR11 survives |
| `default-deny.json` | 49 of 50; DD49 survives |
| my 14 new sabotages | 5 noticed, 9 survive (also with the host tests added, except `host/local.test.ts`, whose control fails in the copy) |

Known survivors, checked at run time:

- **AR11** (removes `--no-new-privs` from `setpriv` in the agent room). Not NTF-1. Second protection: the filter loader sets the same flag (`seccomp.ts`, `prctl`). Removing only that: 19 of 19 pass. Removing both: a test fails. So the second protection is active (`exp14`).
- **DD49** (removes the suspended-agent check in `agentOutboundPermit`). Not NTF-1. Second protection: credential admission refuses first. With the check removed, a suspended agent still gets `AGENT_SUSPENDED` (`exp15`).
- **C2, C3** (remove one of the two byte checks). Confirmed: only the source-reading test notices them; the other 27 tests pass. The author's words "nothing changes that one could see from outside" are right for C3 alone. For C2 they are right only in a clean process: if some code has put a `toJSON` on `Object.prototype`, then without C2 a custom channel gets extra text; without C2 and C3 the webhook sends it too (`exp12`). The unchanged code refuses it. So both layers work, and C2 can be tested at run time (NTF-R14).

A source-reading test is not a runtime attack. I count it separately.

## 9. Channel code in the same process

| Property | State |
|---|---|
| Data minimization of the argument | yes |
| Organization isolation of delivery | yes |
| Destination restrictions | only for the built-in webhook and host alerts |
| Process isolation | **no** |
| Credential isolation | **no** |
| Sandboxing | **no** |

**NTF-ARCH-1 (Medium, architectural risk, documented by the author).** A hostile channel has the rights of AIF: environment, files, keys, database, network, other channels. Shown: a channel of organization A replaced `Reflect.ownKeys` and then read the raw arguments of organization B (`exp11`). Needs hostile code installed by the operator. NTF-1 does not solve this and does not claim to; but the sentence in `notification-boundary.ts`, "it cannot write out the event: it never sees it", is only true for honest code. Remediation: say this plainly; later, run channels in a separate process that receives only the bytes (the connector host already has such rooms).

## 10. Confirmed findings

No Critical and no High finding. All were reproduced by a script, except NTF-R12 and NTF-R13, which are facts read in files. "Parent" means: did it exist at `18b1e07`; for R03 and R05 this was run on the parent, for the others it was read in the parent source or follows from the parent having no such feature. Evidence is in `output/evidence/`.

### NTF-R01 (Low): delivery protections are not tested

- Component: `notifier.ts` `notify`, `host/queue.ts` `sendAlert`, `notification-boundary.ts` constructor.
- Prerequisite: a later change by a developer. Boundary: destination and availability.
- Scenario and observed: change `redirect: 'error'` to `'follow'`, or remove a time limit, or the 20 s default, or the stop on 4xx: all tests pass (RV1-RV5, RV7). With `follow`, the second host really receives the signed notice (`exp14`), also the alert.
- Expected: a test fails. Impact: a regression could send notices to another host without anyone noticing.
- Fix: runtime tests with a real local server for redirect, hanging server, 4xx.
- Parent: the code had the protections; tests not checked there. Not documented. Evidence: `exp13`, `exp13c`, `exp14`.

### NTF-R02 (Low): "one way out" is a convention

- Component: `gateway.ts`, `host/manager.ts`; test 8 in `test/security/ntf1.test.ts`.
- Prerequisite: a later code change. Boundary: mandatory enforcement.
- Observed: added `fetch` in `manager.ts` that posts agent findings or the backup error to the alert webhook: not noticed (RV9, RV10). Added send of the raw approval in `gateway.ts` through `const post = globalThis.fetch`, active by an environment variable: not noticed (RV11).
- Expected: an automatic control fails. Impact: the guarantee can be lost silently.
- Fix: one module owns all sending; a lint rule on imports and on `fetch` by file and by count; a runtime test that records every outbound socket during each event.
- Parent: yes (no boundary). Partly documented (`NTF1-WEBHOOK-SECURITY` section 10).

### NTF-R03 (Low): a failing asynchronous `onNotify` ends the operations broker

- Component: `ops/broker.ts`, case `notify_administrators`.
- Prerequisite: an embedder sets an `async` `onNotify` (TypeScript allows it) and it fails. The shipped `cycle.ts` sets none.
- Observed: unhandled rejection, process exit code 1. Expected: recorded as `notice.failed`.
- Impact: a network problem of the channel stops the internal security agents.
- Fix: await the result inside the `try`, with a time limit. Parent: yes. Not documented. Evidence: `exp10-ops-async-target.log`.

### NTF-R04 (Low): a refused Host Manager alert disappears without a log line

- Component: `host/queue.ts` `drain`, `host/manager.ts` `drain`.
- Prerequisite: an alert that the boundary refuses (changed row, or a text that no longer matches the list).
- Observed: state `dropped`, reason only in `queue.db`; the manager logs 0 lines. The status page shows only a count "given up".
- Expected: a log or security line with the code. Impact: for example "Remote access was turned on" can be lost unseen.
- Fix: log `r.dropped` and each refusal. Parent: no (refusal is new). The one-time drop of old texts is documented; the silence is not. Evidence: `exp9`.

### NTF-R05 (Low): a crash during delivery leaves no notice record and no resend

- Component: `gateway.ts` `commit` (audit written after `await`); approval notices are not queued.
- Prerequisite: process stops while the channel is slow (up to 20 s).
- Observed: approval PENDING, `decision` record present, no `approval.requested`, nothing sent again.
- Expected: record the intent before sending; retry or mark after restart. Impact: an approval may expire and the record does not say whether anyone was told.
- Parent: yes. Not documented. Evidence: `exp8-crash-target.log`, `exp8-crash-parent.log`.

### NTF-R06 (Low): an agent can send small data through the permitted fields

- Component: the permitted fields `category`, `risk`, time, count.
- Prerequisite: the agent is led by hostile text, the attacker reads the webhook, and the policy asks a person for several kinds of actions.
- Observed: the number 731904 was decoded exactly from 10 notices (category only). At 60 approvals per minute this is about 100 bits per minute or more.
- Expected: known and limited. Impact: low in practice (the attacker must read the owner's webhook; approvers see the flood).
- Fix: a notice rate limit per organization and agent; optionally send no `category` and `risk`, or one notice per time window.
- Parent: yes, and much wider. The documents say a notice shows kind and risk, but not this use; their table says an agent cannot send a message out. Evidence: `exp11`.

### Informational

| ID | Finding | Parent | Documented | Evidence |
|---|---|---|---|---|
| NTF-R07 | The agent's request waits for the channel: 13.4 s (webhook defaults, never answers), 20 s (custom channel) | yes (13.4 s; a custom channel had no limit) | yes, "at most 20 seconds" | `exp7` |
| NTF-R08 | With a long `timeoutMs` the audit says `NOT delivered: TIMEOUT`, and the notice is delivered later. With `attempts: undefined` nothing is ever sent (recorded as `NETWORK`) | the second: yes | no | `exp7`, `exp5`, `exp6` |
| NTF-R09 | Retries still say PENDING after revocation, decision, agent suspension, kill switch or organization suspension (no sensitive data) | yes | no | `exp6` |
| NTF-R10 | `https` to private, link-local and metadata addresses is accepted; no DNS pinning (`egress.ts` has such checks, not used here). An internal listener gets a TLS hello, not the notice. Only the operator sets the address. `WebhookNotifier` also allows the name `localhost`; the host settings do not | yes | only "address is the owner's responsibility" | `exp3` |
| NTF-R11 | Two organizations can use one address and secret; a notice has no organization mark, so the receiver cannot tell them apart | related | DEC-1295 explains no names | `exp6` |
| NTF-R12 | The package exports neither `WebhookNotifier` nor `openNotice`; the shipped server configures no approval notifier. Package users cannot use the shipped webhook or its last check | yes | no | source: `package.json`, `src/index.ts`, `server-main.ts` |
| NTF-R13 | Documents on `main` still say the repair is "not on main" (`PROJECT_STATE.md`, `SECURITY_FINDINGS.md`, the verification file). `CHANGELOG.md` does not name the breaking change for own notifiers | n/a | no | source |
| NTF-R14 | Removing byte check C2 can be seen at run time (section 8), so a runtime test is possible; today only a source search guards it | n/a | the author says C2/C3 are only source-tested | `exp12` |
| NTF-R15 | One queue row that is not valid JSON holds back later alerts for 12 rounds (hours). Needs write access to `queue.db` | yes | no | `exp9` |

For R07-R15: the component is named in the row; impact is operational or documentary. Fixes: R07 send after answering, from a durable queue; R08 keep the boundary limit above the channel's total time, ignore `undefined` options; R09 check the approval state before each retry; R10 use the egress address checks or document; R11 warn on equal addresses; R12 export or say so; R13 update; R14 add the runtime test; R15 drop undecodable rows.

## 11. Unverified risks (hypotheses, not confirmed)

- H-1: many held requests could fill the HTTP API (512 connections) or the engine socket (256 in flight) and make another organization get "busy". Needs several agents; not measured.
- H-2: DNS rebinding toward an internal HTTPS service that has a valid certificate. No address check exists; not tested.
- H-3: several AIF processes on one database may each need their own channel settings; not examined.

## 12. Limitations and not performed

No real external receiver or public certificate; no DNS rebinding; no Windows or macOS; full suite only as root (CI ran the ordinary user); `test:sqlite`, dashboard tests and examples not run separately; 21 of 25 sabotage sets not run; not every Host Manager trigger observed on the wire; MCP and engine socket paths read, not attacked; no long soak; no human review; CI logs not read. Timing numbers are from one machine and are not about criterion 13.

## 13. Files read

`src/notification-boundary.ts`, `notifier.ts`, `approvals.ts`, `index.ts` (part), parts of `gateway.ts`, `host/queue.ts`, `host/manager.ts`, `host/config.ts`, `ops/broker.ts`, `owner/server.ts`, `impact.ts`, `server-main.ts`; the diff of the repair; a search over `src/`; `test/security/ntf1.test.ts`, `test/helpers.ts`; `verification/mutate.py`, the four mutant sets, `verification/NTF1-WEBHOOK-SECURITY-2026-12-27.md`, `audit/2026-12-27-ntf1/probe-before.ts`, `package.json`.

## 14. Remediation order

1. NTF-R01 and NTF-R02: make the protections and the single way out testable.
2. NTF-R03, R04, R05: failures must not crash or disappear.
3. NTF-ARCH-1: state it clearly; decide about process isolation for channels.
4. NTF-R06 and R07: notice limit; send outside the request.
5. The rest.

Nothing was fixed. Fixing needs a separate order from the owner.
