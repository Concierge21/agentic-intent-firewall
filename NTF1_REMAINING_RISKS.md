# NTF-1: what is still open

Date: 2026-12-28. Branch `security/2026-12-28-ntf1-remediation`, not on `main`. Written by the author of the repairs.

**NTF-1 stays PARTIAL. Production stays NO-GO. Connect no custom webhook in production. Leave `onDeviation` at `BLOCK`.**

## 1. Open findings

| ID | What can still happen | Severity | What it needs |
|---|---|---|---|
| NTF-ARCH-1 | A channel is code inside AIF. A hostile one can read keys, the database and other organizations' data. The new checks do not hold it: it can undo them | Medium | Channels in a process of their own that gets only the finished bytes |
| NTF-R06 | An agent can signal small data through the category, risk, time and number of notices. Whoever reads the webhook can read it | Low | A limit on notices for each agent, or notices without category and risk. The owner's decision |
| NTF-R07 | A request that needs approval waits for the channel: at most 20 seconds | Info | Answer first, send afterwards |
| NTF-R09, in part | After a restart a notice of a closed approval is not sent. Tries within one running round still go on after the approval was withdrawn | Info | Look at the approval before each try |
| NTF-R11 | Two organizations can use one address and secret; the receiver cannot tell their notices apart | Info | A warning at the start |
| NTF-R12 | The package does not export `WebhookNotifier`, and the shipped server connects no channel for approvals | Info | The owner's decision, after ARCH-1 |
| NTF-R14 | Byte check C2 has no test while the program runs | Info | A test with a changed `Object.prototype` |

## 2. The guard against new ways out (R02): what it finds and what not

**It finds, by reading the source** (`test/support/ways-out.ts`; folders `src`, `launch`, and `dashboard/serve.mjs`): every new, changed or missing use of the network functions, of modules that open connections or start programs, of outside packages, of code made at run time, of AIF's own senders and of channels and adapters. Other names, wrappers and detours that were tried are found (`NTF1_REMEDIATION_TEST_MATRIX.md`).

**It refuses, while the program runs** (`src/netguard.ts`): any connection AIF's own code opens during an agent's request, and any connection of the Host Manager that is not one of its known ones. The refusal is recorded.

**Outside its reach:**

1. A line in the list stays the same, but the value it sends is changed further up. For notices and alerts the sender still checks the finished bytes; for adapters nothing of this kind does.
2. A permitted value that says something by being chosen (NTF-R06).
3. Code in the engine's own server process that runs outside an agent's request, for example on a timer. There only the reading finds it.
4. Outside packages, native add-ons and started programs. They are listed, not examined.
5. A file written for somebody else to send.
6. Code of the owner: channels, adapters and the judge of intentions. It runs outside the watch on purpose.
7. Hostile code in the same process. It can undo the watch.
8. A person who adds a line to the list without a good reason. The list makes a new way visible in the change; somebody still has to read it.
9. The guard is a test. Who does not run the tests is not warned, except by the refusal while the program runs.

So: a bypass by mistake is now hard to miss. **A bypass on purpose is not impossible.**

## 3. Delivery and crashes (R05)

- **No "exactly once".** A receiver can get the same notice several times (up to 3 rounds with several tries each), always with the same `id`. It has to drop repeats itself.
- After 3 interrupted rounds the end is `UNKNOWN`. Nobody is told by itself; it stands in the audit.
- With the memory backend nothing survives a crash.
- An own notifier without `destination` is not used again after a crash.
- The approval stays valid whatever happens to its notice. Look at the open approvals; do not rely on the notice.
- The keyed hash shows a changed notice. Who has AIF's key can make a right one.
- Database step 13 adds one table. An older AIF refuses the database afterwards, so going back needs a backup from before.

## 4. Host Manager (R04) and internal agents (R03)

- Alerts belong to the owner of the computer, not to one organization. The record says `host` instead of an organization.
- When the journal cannot be written, the alert stays in the queue: it is not lost, but it also does not end.
- `onNotify` is not tried again after a failure, and what waits when the program stops is `unknown`.
- A channel that computes for a long time without a pause still stops the whole process (H-04 of the review). A time limit cannot help there; only a process of its own does.

## 5. Changes the owner has to know before a merge

1. Receivers in a private network get nothing until `allowPrivateNetwork` is set.
2. A receiver that answers with a redirect gets nothing.
3. Alerts that wait during the update and come from an older version are given up, with a record.
4. A test connection given by the operator (`fetchImpl`) is not checked for its address. It is meant for tests only.

## 6. Not tested

- A real receiver on the internet with a public certificate, a real DNS server that changes its answer, a real network between computers.
- The test that connects to an address of the own network is skipped where the computer has none, as here. The address rules themselves are tested.
- GitHub's own runs: they need a push, and that was not permitted.
- Windows, macOS, a running systemd.
- Whether requests that wait for hanging channels can use up the slots of the HTTP interface (H-05 of the review). Per organization at most 64 now wait for a channel.
- **Review by somebody else.** All tests here were written and run by the author of the repairs.
