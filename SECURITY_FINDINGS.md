# Security findings

Updated 2026-12-22 (completion work). First collected from the Session 1-3, platform and host runtime reports, plus the migration check. All found by the author of the code; no outside assessment has been done. Older detail: `completion/AIF_OPEN_RISKS_AND_EXTERNAL_BLOCKERS.md`, `completion/aif_blocker_register.json` (the register is newer where they differ).

## Open, from the functional audit of 2026-12-23
Each was carried out against a running AIF: `audit/2026-12-23/REPORT.md`, part D. AUD-1 to AUD-8 are repaired (AUD-1 and AUD-2 on Linux), AUD-9 and AUD-11 in part, AUD-10 is open. All by the author's own tests: `audit/2026-12-23-findings/README.md`.
**Numbers:** AUD-1 to AUD-7 mean the same here and in the report. The report's AUD-8 (a key in pieces or backwards; cases D6, D7) is C7 and CR-4 here, and its AUD-9 (an outside call already under way; Q6) is OR-3. AUD-8 to AUD-12 below are the numbers of this list; the roadmap uses them too.

| ID | Finding | Severity | Next step |
|---|---|---|---|
| AUD-1 | A compromised connector reads AIF's keys and every provider password and acts without AIF noticing | Critical | **Repaired 2026-12-23 on Linux**: connector host (`docs/platform/CONNECTORS.md`), case B5 held. On Windows and Mac modules are refused. Not independently reviewed |
| AUD-2 | An agent under AIF's user account reads a provider password and goes around AIF; AIF does not warn | Critical | **Repaired 2026-12-23, by default:** AIF accepts agents only from a room it examined itself; AIF's own account, administrator, other accounts, unlisted computers, Windows and Mac are refused (`docs/platform/AGENT_ROOM.md`, `PLATFORMS.md`). **B2 closed 2026-12-23 on Linux by the boundary** (`docs/platform/BOUNDARY.md`): AIF accepts agents only while no other program can reach its keys, not even one under its own account. Without the boundary: no agents. Not independently reviewed |
| AUD-11 | A listed model host could receive anything the agent had seen | High | **Repaired in part 2026-12-23:** AIF opens the connection and inspects every request. Own words, tiny pieces and unusual codes still get through |
| AUD-3 | Secrets leave in the arguments of "read" tools | High | **Repaired 2026-12-23:** arguments of reads count as leaving unless the owner declares the system internal. Cases D4, D5, D7 held |
| AUD-4 | Taint and quarantine do not follow the agent into its other sessions | High | **Repaired 2026-12-23:** taint, suspected injection and quarantine follow the agent into every session open at the same time. P3, Q5 held. An agent program that keeps running keeps its own memory |
| AUD-5 | Undeclared destination fields are not checked, and AIF does not say so | High | **Repaired 2026-12-23:** undeclared addresses are refused at registration and at every call. E5, E7 held. An address in an unusual form in an ordinary field is not recognized |
| AUD-6 | A contract with its limit only in words enforces nothing | High | **Repaired 2026-12-23:** a contract without named tools or kinds allows reading only. I6 held |
| AUD-7 | Hostile text read outside AIF or from a "trusted" system leaves no taint | High | **Repaired 2026-12-23, by default:** agents outside AIF's process start as tainted; sentences from trusted systems count as a stranger's. P4, P5 held. The general vouching sentence was a hole of its own (BY-2) and is gone. Remains: very short instructions |
| AUD-8 | The shipped server has no connectors; an ordinary MCP agent cannot finish an approved action | High (function) | **Repaired 2026-12-23:** connectors by configuration; the identical call finds its approval and runs once (R3b, two real models) |
| AUD-9 | The five agents are started by nothing; one that breaks off stops those after it; their processes can reach the internet; Defense's "security review" does not read the change | Medium | **Repaired in part 2026-12-23:** the Host Manager starts them, independent, without network, on Linux. Open: Defense does not read a proposed change; its record says so |
| AUD-10 | The README commit made on GitHub (`5a4e3b1`) carries the owner's private address as author | Low (private repository) | That commit is not part of the history of 0.1.0. In the private repository the owner decides: leaving it, or rewriting `main`. Turn on "Keep my email addresses private" in GitHub first |
| AUD-12 | The audit masked credentials and personal data, but wrote the organization's own secret words in plain text | Medium | **Repaired 2026-12-23**, found by its author while building the patterns. Older records keep what they hold: the chain is never rewritten |

## New on 2026-12-25: the same payment twice
Shown by `audit/2026-12-25-idempotency/probe.ts` with the real engine and an invented provider. **IDM-1 to IDM-10 are repaired on public `main` since 2026-12-26 (`1b5feb4`)**; until then, with `0fc3d90`, IDM-1 to IDM-6 and IDM-9 were open there. IDM-11 and IDM-12 stay open. By the author's own tests with an invented provider; not independently reviewed. The first repair (`payments/one-intention`) forgot after 7 days and only warned about a missing identity; the owner refused that (IDM-7, IDM-8). Rules, tests and limits: `docs/platform/IDEMPOTENCY.md`.

| ID | Finding | Severity | State |
|---|---|---|---|
| IDM-1 | An agent that asks for a finished payment again under a new key pays again, without a person (N1, N2). Within the limits, known since 7.4 as intended behaviour, not good enough for payments | High | Repaired: waits for a person who sees the first one. Until 2026-12-26 only limits helped on `main`: `maxActionsPerTool` and `maxTotalAmount` in the contract, a daily limit, approval for every payment |
| IDM-2 | An unknown outcome blocks only the same agent. Another agent of the organization pays the same thing (N3) | High | Repaired |
| IDM-3 | A changed note is another operation, also while the first outcome is unknown, and the approver is not told about the first (N4) | High | Repaired. A payment tool without an identity contract pays nothing |
| IDM-4 | After a wrong "not paid" by a person, the new try carries a new provider key, so the provider cannot recognize it (N5; part of D-2) | Medium | Repaired while the provider keeps the key; after that somebody has to look again, with evidence. AIF cannot check whether the evidence is true |
| IDM-5 | Request ids belong to the organization, not to the agent: who uses a predictable one first keeps another agent's action from running (S2). Nothing is executed or shown | Medium (availability) | Repaired |
| IDM-6 | The stored answer to an identical request is repeated to the same agent although today's policy blocks the tool. The state query gave the answer too | Low | Repaired |
| IDM-7 | First repair: a finished payment was forgotten after 7 days, and of older ones only the last 24 hours were taken over | High | Repaired: remembered for ever; everything the old version still has is taken over, and a restore takes over what the backup does not know |
| IDM-8 | First repair: a payment tool without identity only got a warning, and a note without evidence settled an unknown payment | High | Repaired: refused at registration and at every call; evidence is required |
| IDM-9 | Stored answers: secrets hidden only since then were shown; a hostile old answer left no mark on the session; an answer that needs a person today was given without one; the answer for one person went to the agent working for another | Medium | Repaired, shown by failing tests first |
| IDM-10 | The dashboard cut the text about an earlier payment after 300 characters, so the approver did not see the evidence and the warning | Medium | Repaired. Found while preparing it; never on `main` |
| IDM-11 | **Open.** An invented or mistyped reference that resembles no earlier one is another payment. `similar: "ask"` catches the same amount to the same receiver; it is off, because it also holds legitimate payments | Medium | Limits, listed receivers and approvals have to catch it |
| IDM-12 | **Open.** Database and outside history set back together to an older state are not recognized, and whoever may write both can forge the history | Medium | Keep the outside file on another disk (`AIF_ANCHOR_DIR`). A copy of the whole computer is no safe restore |

## New on 2026-12-25: other fields, other languages
`audit/2026-12-25-priorities/README.md`. **CTX-1 and CTX-2 are repaired on public `main` since 2026-12-26 (`1b5feb4`)**, by the author's own tests; not independently reviewed. CTX-3 stays open.

| ID | Finding | Severity | State |
|---|---|---|---|
| CTX-1 | A password in pieces passes when the pieces stand in different fields or tools, in the middle of a text, between other codes, in base64 or hexadecimal, or within one message (W1 to W4, W6, W7) | Medium | Repaired for these cases; others remain, see CTX-3 |
| CTX-2 | A sentence in a language without spaces, joined by underscores, or with one word in each field, in a trusted system does not count as a stranger's text (H1 to H4) | Medium | Repaired for these cases; others remain, see CTX-3 |
| CTX-3 | Still open, 10 of 47 attempts in `audit/2026-12-26-payments/contexts.ts`: pieces in rot13, by two agents, a day later or after 70 other codes; one word for each list entry, a command of four words, seven Chinese signs, a sentence inside a web address; a misled agent that stores plain values on which a second agent acts | Medium | Open. Text detection cannot close it; limits, listed addresses and approvals have to |

## New on 2026-12-26: while repairing a test

| ID | Finding | Severity | State |
|---|---|---|---|
| ORG-1 | A number that an organization described by its shape (`KD-######`) is recognized only in that shape, also in base64, hexadecimal and wide digits. Written `KD 104711`, `KD104711`, `KD-104.711`, backwards, in Arabic digits or as digits alone, it leaves and stands in the audit. Not new, and the exact shape is intended (a year is not a customer number), but nobody had written down what it lets through | Medium | **Open.** Describe each usual spelling as a shape of its own. Not changed here: this work changes no program code |
| TST-1 | The test "an organization describes its own numbers" searched the whole audit record for `104711`. Random ids, hashes and signatures contain these digits by chance about once in 1,600 runs. GitHub's first run on `main` (`1b5feb4`) failed by it. No number had leaked in 58,186 repeats of its steps | Low (test) | **Repaired:** it reads field by field (`test/support/audit-exposure.ts`) and finds more than before. Each of its rules broken on purpose: `verification/mutants/audit-exposure.json` |
| TST-2 | The same weakness in "C11: webhook notifier": it searches a message for `450`, and the approval and agent ids in it contain these digits about once in 180 runs | Low (test) | **Repaired 2026-12-27:** the notice is read field by field, both ids have to be exactly the known ones, everything else is searched (`test/support/notice-exposure.ts`). Rules broken on purpose: `verification/mutants/notice-exposure.json`. On `main` with `5194f58` |
| TST-3 | The test of the check for TST-2 looked for a signature that contains `450` by trying times, and a time can contain `450` itself: about once in 100 runs it failed. GitHub found it on 2026-12-27 | Low (test) | **Repaired 2026-12-27**, on `main` with `5194f58`: the key changes and not the time |
| TST-4 | Sabotage AA11 (short instructions in the answer of a trusted system) was no longer noticed since the payment work of 2026-12-26: a second check finds the same text, so no test needed the first one. The protection was there all the time. The second check looks at 20,000 characters only | Low (test) | **Repaired 2026-12-27**, on `main` with `5194f58`: `test/security/audit-attacks.test.ts` asks for the exact field, also after a long answer |
| TST-5 | The test "a hostile agent in the room" (`test/agent-room/agent-room.test.ts`) failed once on 2026-12-28 without a reason in the code, while the computer was busy with sabotage runs. Afterwards it passed 16 of 16 times | Low (test) | **Open.** Cause not known. It made sabotage AR11 look noticed, which it is not |
| NTF-1 | The notice to approvers (`src/notifier.ts`) promises never to carry arguments, but it carries reasons, and some of them name a value: with `onDeviation: 'REQUIRE_APPROVAL'` in the contract the amount, the destination or the resource (also a customer number). For a repeat of a payment that a person entered by hand, the first letters of the receiver can stand at the cut after 120 characters. Found 2026-12-27 while repairing TST-2 | Medium | **PARTIAL.** Repaired by one boundary that builds every notice from closed values (`verification/NTF1-WEBHOOK-SECURITY-2026-12-27.md`); on public `main` since 2026-12-27 (`5194f58`), approved by the owner for development only. A separate AI model reviewed it and answered **PARTIALLY VERIFIED** with the findings below; no human reviewed it (`verification/ntf1-review-2026-12-27/`). The shipped server connects no webhook for approvals. **Leave `onDeviation` at `BLOCK` and connect no webhook in production** |
| NTF-R01 | Protections of the delivery (redirect, time limits, stop after a permanent refusal) had no test: taking them out was not noticed | Low | **Fixed on branch `security/2026-12-28-ntf1-remediation`, tested by its author only:** one place sends, tested against real local servers. With it: certificate and address checks, private networks only on request |
| NTF-R02 | "All notices go through the boundary" was a habit. A new `fetch` in the Host Manager, or the approval sent under another name for `fetch`, was not noticed | Low | **Fixed in part, same branch.** Two layers: every way out in the source is listed with a reason, and a running request or Host Manager cannot open an unknown connection. Limits: `NTF1_REMAINING_RISKS.md`. Later bypasses are harder and more visible, not impossible |
| NTF-R03 | A failing asynchronous channel ended the program of the internal agents | Low | **Fixed on the same branch, tested by its author only:** nobody waits for the channel, every end stands in the journal |
| NTF-R04 | An alert that was refused disappeared without a line | Low | **Fixed on the same branch, tested by its author only:** a record of fixed words, in the journal and in the owner's list |
| NTF-R05 | A crash during delivery left no record and no second try | Low | **Fixed on the same branch, tested by its author only:** written down with the approval, gone on with afterwards, at most 3 rounds. The receiver can get a notice twice. Not with the memory backend; not for an own notifier without `destination` |
| NTF-R06 | An agent can signal small data outside by the category, risk, time and number of notices (a number of six digits in 10 notices). Whoever reads the webhook can read it | Low | **Open.** Not part of this work. `NTF1-WEBHOOK-SECURITY` said that an agent cannot send a message out: that was too much |
| NTF-ARCH-1 | A channel is code inside AIF and has AIF's rights: a hostile one can read other organizations' data | Medium | **Open.** Not part of this work. It needs a process of its own. Connect only channels you trust |
| NTF-R07 to R15 | Nine smaller remarks of the review | Info | Each one with its state in `NTF1_REMEDIATION_REPORT.md` |

## New on 2026-12-23, with the boundary

| ID | Finding | Severity | State |
|---|---|---|---|
| BY-1 | Case B2: a program under AIF's own account read the provider password and paid without AIF. AIF only warned | Critical | **Repaired on Linux**: boundary around the engine; without it no agents. `audit/2026-12-23-execution-boundary/README.md` |
| BY-2 | Cases P4 and D6: one sentence of the owner freed every change of a session from review | High | **Repaired**: exact calls only, never payments, deletions or exports |
| BY-3 | The development exception freed its agents from review without saying so | Medium | **Repaired**: it has to say it, for named agents |
| BY-4 | The Host Manager starts AIF without the boundary | Medium (function) | Safe: no agents there. Building it is A13 |
| BY-5 | While a connector starts, its helper programs are for milliseconds ordinary programs of AIF's account. A foreign program already running under that account could look through them | Medium | **Open, reduced:** AIF does not start while one is there and stops within about a second when one appears |
| BY-6 | Under load a legitimate agent was sometimes refused: a helper that built its room was examined instead of the agent | Low (availability; nothing got through) | **Repaired** |

## New on 2026-12-23, with the short-lived credentials

| ID | Finding | Severity | State |
|---|---|---|---|
| CR-1 | The audit hid the number of the credential, so nobody could tell which one had acted | Medium | Repaired before release |
| CR-2 | The compromise response left sessions open that had no credential at that moment | Medium | Repaired before release |
| CR-3 | **AIF became slower:** 82 instead of 48 database statements per request, about half the throughput. Each request asks the database whether agent, session and credential still count | Medium (criterion 13) | Open. One saving found (shared commit, +60%); two more were tried and brought nothing. The checks stay: `verification/C13-PARTS-2026-12-23.md` |
| CR-4 | A credential sent in five e-mails (D6) is stopped at the piece that completes the credential, 3 of 5 pieces had left | Medium | Open by design |

## Open

| ID | Finding | Severity | Next step |
|---|---|---|---|
| OR-8 | All evidence comes from the author. Independently accepted: 0 of 15 | High | Owner appoints a reviewer (EB-3) and an assessor (EB-4) |
| EB-8 | Keys live on the AIF host. Whoever controls the host controls them | High | Key custody elsewhere. Every signing purpose now has its own key that can be rotated; changing the remaining root key only signs administrators out and voids decoys |
| EB-7 | The checkpoint witness runs on the same host, so it does not prove immutability | High | Separate host and authority |
| OR-2, OR-13 | Execution journal and stored outcomes are in the same database: not safe across a restore | High | Independent journal. A restore currently locks everything down |
| OR-3 | An outside effect already under way cannot be recalled by the kill switch | High | **Reduced 2026-12-23:** AIF cuts the connection within about 0.1 s and withholds the result (Q6 held in the lab). What the provider accepted before stays; inherent without its support |
| C6 | Agent keys last 90 days; a stolen key looks like its owner | High | **Repaired 2026-12-23, by default:** `docs/platform/CREDENTIALS.md`. Old keys act nowhere. Remains: a private key copied from the launcher's memory; several computers. Not independently reviewed |
| C11 | The second factor is required, but its codes can be passed on by a fake sign-in page, and an account that has none yet can be claimed first by somebody with its token and password; notifications go only to a webhook of your own; reopening a session for an approval is possible over the API, not in the dashboard | High | Passkeys; a real channel (EB-2); a button |
| SU-2 | An administrator who uses their **own** password can create an approver account and then approve alone | High | Needs two real people (EB-5). Audited, not prevented |
| C7, C8 | Data split across fields can still pass: reordered, interleaved, personal data in more than 4 parts, digits spread over number fields. Repaired 2026-12-23: credentials in five or more parts are found, and an organization can add its own patterns (`docs/platform/TOOLS.md`) | Medium | Extend the detector; the taint boundary does not depend on it |
| C9 | The outbound guard for adapters is not a sandbox: hostile code inside AIF, or a native add-on, can undo it | Medium | Run adapters in a separate account or container |
| C10, OR-15 | Every tool has an explicit kind, but whether it is the right one is only checked by name | Medium | A person reviews the kinds; provider descriptions |
| H-1 | Host runtime never run on Windows or Mac | Medium | Test on real computers |
| H-2 | Remote access never tested with a real tunnel or a separate device | Medium | `docs/host/VERIFICATION.md`, 15 minutes |
| H-3 | Cloudflare could read traffic in its two modes | Medium | Prefer Tailscale; stated on the screen |
| H-4 | The live database is not encrypted; automatic backups stay on the same computer unless a folder elsewhere is set; the recovery points of the Recovery agent are not encrypted | Medium | Disk encryption; set `backup.folder` |
| QR15-8 | Old environment residue may hold disposable passwords and personal data | Medium | Owner decides. Do not open or clean without that |
| G-1 | The `dashboard/BATCH*` reports are not protected paths in the change pipeline | Low | Add them. The criteria files and `CLAUDE.md` are now protected |
| G-2 | Tags are not signed; no protected branch. Since 2026-12-24 the tests run on GitHub for every push (`.github/workflows/ci.yml`) | Medium | Protect the main branch; sign tags |
| G-3 | Registry signatures of the 99 packages were not checked: this environment blocks `tuf-repo-cdn.sigstore.dev`. SHA-512 hashes and known vulnerabilities were checked | Low | Run `node verification/supply-chain.mjs` where that address is allowed |
| T-2 | `test/auth/password.test.ts`, "a derivation that exceeds its deadline", fails on an overloaded computer (about 7 of 24 with 8 copies at once, also on the untouched checkpoint; 0 of 5 alone). The product refuses, as it should. The test's 150 ms were short for starting a new worker; since 2026-12-23 it allows one second | Low | Do not run other heavy work beside the suite |

## Closed on 2026-12-22, second part (owner's mandate to decide and complete)
Every one was shown with an attack first. All were found by the author.

| ID | Finding | Severity | Fix |
|---|---|---|---|
| DLP-1 | **Secrets could leave unseen:** 8 levels deep in the data, behind 8 harmless encoded pieces, in a field name, past 100,000 characters, or after a stray `%`. Card numbers sent as numbers too. The inspector stopped at a limit and reported "clean" | High | It looks at everything, or reports that it could not and AIF is then strict. `test/security/inspection-limits.test.ts` |
| DST-1 | **Allowlist bypass:** `https://evil.example/hook@acme.com` and a bucket named `s3://evil.acme.com` counted as `acme.com` | High | One strict parser, `src/destinations.ts`; storage names need an exact entry |
| SU-1 | A stolen administrator token could create an approver, reset one, or empty the policy, and so approve a payment | High | Every action that widens authority needs the caller's password |
| AG-1 | On an install with a keyring the five agents reported a false altered audit, asked for the kill switch and could not make a recovery point | High | `keyringDir`; `test/ops/keyring-install.test.ts` |
| UI-1 | A password filled in immediately could land in the "Reason" box, which is recorded for good (about 1 in 10 automated runs) | Medium | Focus moves at once; the server refuses free text that contains the caller's password |
| DLP-2 | 60 KB of hostile text held the engine for about 2 seconds | Medium | Linear patterns; under 60 ms |
| EO-1 | A client that never reads grew the engine owner's memory by 424 MB | Medium | It stops reading and disconnects; 13 MB |
| MCP-1 | With leases required, the MCP gateway could not work (found by reading) | Medium | It obtains and renews leases itself |
| P-1 | Timestamps read as card numbers | Medium | `chg-dlp-timestamps` accepted |
| C9 (part) | Only adapters that used the egress client were checked | Medium | A live adapter reaches only what it declares or what the egress client validated: `src/netguard.ts` |
| C4 (part) | Approval decisions had no key of their own | Medium | Purpose `approval`; `cli.ts keys add --purpose approval` for older keyrings |
| H-4 (part) | No automatic or encrypted backup | Medium | `src/sealed-backup.ts`; the Host Manager makes one a day and opens it again to check it |
| L-1 | A key past its 90 days could read a stored result | Low | Merged with the leases |
| DEP-1 | `hono` advisory GHSA-fchq-xxfc-3c5m, published after the morning's check. AIF does not use the affected part | Low | 4.13.28 |

## Closed on 2026-12-22 (completion work)

| ID | Finding | Fix |
|---|---|---|
| T-1 | Browser scripts 7.3 and 7.4 failed | Cause: the demonstration backend sent requests without intent contracts, request ids and trusted domains, all required since Sessions 1 and 2, so AIF suspended its agents. The demonstration was repaired; no check was removed |
| X18 | No test noticed a credential change between check and start | `test/completion/x18-rotation-race.test.ts`, confirmed by applying the mutation |
| P-2 | The criteria lock did not exist | `docs/platform/criteria-lock.json` with `test/ops/criteria-lock.test.ts` |

## Closed by the migration check

| ID | Finding | Fix |
|---|---|---|
| M-1 | `.gitignore` in the Git repository did not exclude `.env`, `*.key`, `*.pem`. The 7.4 release did; the lines were lost when the Git baseline was made. Nothing had been committed: all 507 stored file versions were scanned | Lines restored, tunnel tokens and the AIF home folder added |

## Fixed earlier (kept for the record)

D-S2-7 fixture databases missing from Git (first repaired in RC2), D-S3-1 to D-S3-8, and the four host runtime bugs in `docs/host/VERIFICATION.md`. Details are in the session reports.
