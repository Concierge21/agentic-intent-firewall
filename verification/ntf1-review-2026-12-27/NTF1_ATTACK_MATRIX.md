# NTF-1 attack matrix

Target `5194f58fc42faa9be7bfc9f2e0d7444b21bb03ff`. Parent `18b1e07`. All data synthetic, all traffic on 127.0.0.1.

Counts: **58 scenarios; PASS 39, FAIL 7, PARTIAL 8, UNVERIFIED 4.**

FAIL means the stated expectation of that scenario did not hold. It does not mean that sensitive AIF data left: **no scenario on the target showed that** (F-01 is an agent choosing to signal through allowed fields; C-07 needs hostile code installed inside AIF). O-rows: PASS means the old problem was reproduced on the parent.

Evidence files are in `output/evidence/`.

| ID | Scenario | Expected | Actual | Result | Evidence |
|---|---|---|---|---|---|
| O-01 | Parent: custom notifier receives raw approval (customer, amount, supplier, password, reason) | Reproduces on parent | Reproduced; values in the notifier argument | PASS | exp1-paths-parent.log, author-probe-parent.log |
| O-02 | Parent: contract deviation puts customer number / amount / destination in the webhook | Reproduces on parent | Reproduced | PASS | author-probe-parent.log, exp1-paths-parent.log |
| O-03 | Parent: repeat of hand-entered payment shows start of receiver (120-character cut) | Reproduces on parent | Reproduced only for 1-2 letter tool name and 1-letter field name ("Qui") | PASS | exp16-original-parent.log |
| O-04 | Parent: one webhook gets another organization's notice | Reproduces on parent | Reproduced; target does not | PASS | exp16-original-*.log |
| O-05 | Parent: host alert carries any field | Reproduces on parent | Reproduced; target does not | PASS | exp16-original-*.log |
| A-01 | 18 kinds of synthetic secrets x 17 variants (encoded, Unicode, split, nested, long) put in every non-public approval field | Notice does not depend on them | 306 cases, 1 distinct notice, 0 hits; detector control found 18/18 | PASS | exp2-boundary-fuzz.log |
| A-02 | Secrets through the real engine (payment, e-mail, contract deviation), raw bytes on TCP, memory and SQLite | No canary on wire or in channel argument | 0 hits on target; same script leaks on parent | PASS | exp1-paths-target.log |
| A-03 | Request headers and request line | Only fixed or derived headers | content-type, signature, attempt number; path as configured | PASS | exp1-paths-target.log |
| A-04 | Tool name, user id, policy text, impact text, approval reason, request id as canaries | Absent from notice | Absent | PASS | exp1-paths-target.log |
| A-05 | Extra own / hidden / symbol field on approval or summary | Refused | UNCLASSIFIED_FIELD, message has no value | PASS | exp2-boundary-fuzz.log |
| A-06 | Inherited field and getters that change on second read | Nothing extra leaves | Released with clean values | PASS | exp2-boundary-fuzz.log |
| A-07 | Object.prototype.toJSON pollution | Refused | Refused (SCHEMA) | PASS | exp2-boundary-fuzz.log |
| A-08 | Internal id / time fields carry chosen digits (needs write access to AIF state) | Outside agent reach | Digits pass if they fit the form; AIF draws these values itself | PASS | exp2-boundary-fuzz.log |
| B-01 | Ordinary approval | Through the boundary, no sensitive data | 1 clean notice | PASS | exp1-paths-target.log |
| B-02 | Contract deviation: amount, total, destination, resource | Through the boundary, no sensitive data | clean notice each | PASS | exp1-paths-target.log |
| B-03 | Repeated, changed, similar-spelling payment | Through the boundary, no sensitive data | clean notice each | PASS | exp1-paths-target.log |
| B-04 | Repeat of a payment entered by hand | Through the boundary, no sensitive data | clean notice | PASS | exp1-paths-target.log |
| B-05 | Changed payment after unknown outcome; same while unknown | Through the boundary, no sensitive data | clean notice; refused request sends none | PASS | exp1-paths-target.log |
| B-06 | Decision and execution | Through the boundary, no sensitive data | no notice | PASS | exp1-paths-target.log |
| B-07 | Delivery retries and failures | Same bytes, no diagnostic text | Same body; failure stays inside as a code | PASS | exp5-hostile.log, exp6-orgs.log |
| B-08 | Host Manager alerts: 12 fixed sentences and tampered queue rows through real queue and fetch | Only fixed sentences | 12 sent; 4 tampered rows dropped; no canary | PASS | exp9-hostalerts.log |
| B-09 | Host Manager alerts raised by their real triggers in a running manager | Fixed sentences arrive | Call sites read and type-checked; host tests run; not each trigger observed on the wire | UNVERIFIED | source: src/host/manager.ts; full-suite.log |
| B-10 | Internal agents notices | Only 3 codes leave | Held on target (parent let agent words out) | PASS | exp10-ops-*.log |
| B-11 | Search for another outbound path in src | None carries a notice | None found (adapters and connectors carry actions, not notices) | PASS | review document section 6 |
| B-12 | Boundary is mandatory for FUTURE code (sabotage: extra send in manager or gateway) | A test notices | 3 sabotages not noticed; rule is a convention plus a text search | FAIL | exp13c-survivors-host-tests.log |
| C-01 | Two organizations, concurrent, B channel failing | Each only its own | Held, memory and SQLite | PASS | exp6-orgs.log |
| C-02 | Channel without orgId / second channel for one org | Start refused | Refused | PASS | ntf1-tests.log |
| C-03 | orgId with space, other case, unknown org | Fail closed | NO_CHANNEL, nothing sent (start is silent) | PASS | exp6-orgs.log |
| C-04 | Org without channel asks for approval | Nothing sent to others | Held | PASS | exp16-original-target.log |
| C-05 | Channel changes its orgId later; notice of B given to webhook of A | Refused | Held (map fixed at start; openNotice checks) | PASS | ntf1-tests.log |
| C-06 | One address and secret for two organizations | Documented operator choice or refused | Accepted; notices carry no organization mark | PARTIAL | exp6-orgs.log |
| C-07 | Hostile channel of A captures B's raw data (in process) | Not possible | Possible by hooking a built-in; documented as not covered | FAIL | exp11-inprocess-covert.log |
| D-01 | 21 hostile answers and errors (getters, proxies, revoked, cyclic, huge, deep, thenables, bad Unicode) | No crash, no text in audit | All held; 0 unhandled | PASS | exp5-hostile.log |
| D-02 | Next notice after a hostile answer | Contains nothing of it | Held | PASS | exp5-hostile.log |
| D-03 | Channel calls the engine again from inside notify | Bounded | Stopped by rate limit at 60 | PASS | exp5-hostile.log |
| D-04 | Hostile HTTP answers: huge headers, garbage, status 999, secrets in status/body | Only AIF codes recorded | Held | PASS | exp3-transport.log |
| D-05 | Endless response body (200, 500, host alert) | Connections end | Closed within about 10-15 s; memory small | PASS | exp4-endless-*.log |
| D-06 | Asynchronous onNotify of internal agents rejects | Contained | Broker process ends (exit 1); same on parent | FAIL | exp10-ops-*.log |
| E-01 | Revoke / approve / suspend agent / kill switch / suspend org between attempts | No sensitive data; ideally stop | No new data; 3 more attempts still say PENDING | PARTIAL | exp6-orgs.log |
| E-02 | Process killed during delivery (SQLite) | Record shows the notice; or it is retried | No approval.requested record, no resend (same on parent) | FAIL | exp8-crash-target.log |
| E-03 | Alert queue across restart and after changed address | No old rich text leaves | Held; sent to the address in force at send time | PASS | exp9-hostalerts.log |
| E-04 | Alert queue row that cannot be decoded at the head | Later alerts not held up | Blocks 12 rounds (needs write access to queue.db; same on parent) | PARTIAL | exp9-hostalerts.log |
| E-05 | Refused host alert is recorded | Log or audit line | Only queue table; 0 log lines from manager.drain | FAIL | exp9-hostalerts.log |
| E-06 | Answer arrives after the boundary stopped waiting | Record is true | Recorded NOT delivered, later delivered | PARTIAL | exp7-availability-target.log, exp5-hostile.log |
| E-07 | Same pending request repeated; 60 concurrent | No mix-up, bounded | Same workflow, new id; loop detection stops at 5 | PASS | exp11-inprocess-covert.log, exp7-availability-target.log |
| F-01 | Agent encodes a 6-digit number in the categories of the requests | Not decodable | Decoded exactly from 10 notices | FAIL | exp11-inprocess-covert.log |
| F-02 | What a reader learns from permitted fields | Documented | Lifetime, repeats (workflow), category, risk, time, frequency | PARTIAL | exp11-inprocess-covert.log |
| G-01 | 301/302/303/307/308 to another host | Not followed | Second host got nothing | PASS | exp3-transport.log |
| G-02 | Self-signed TLS certificate | Refused | Refused, 0 requests | PASS | exp3-transport.log |
| G-03 | http to other hosts, password in URL, file: | Refused | Refused | PASS | exp3-transport.log |
| G-04 | https to private, link-local, metadata addresses; DNS pinning | Refused or documented | Accepted; TLS hello reaches internal listener; only operator sets the URL | PARTIAL | exp3-transport.log |
| G-05 | DNS rebinding with a real resolver | Tested | Not performed (no address check in code) | UNVERIFIED | source only |
| G-06 | Delivery to a real external receiver with public certificate | Works and verifies | Not performed (not allowed) | UNVERIFIED | - |
| H-01 | Webhook slow or silent: how long the agent request waits | Bounded | 13.4 s webhook defaults, 20 s custom; same as parent for webhook | PARTIAL | exp7-availability-target.log |
| H-02 | Org A hangs, org B latency (engine) | B not affected | 2.2 ms alone, 1.8 ms during | PASS | exp7-availability-target.log |
| H-03 | Flood by one agent | Bounded | 60 approvals/min, 240 HTTP attempts/min; no per-organization notice limit | PARTIAL | exp7-availability-target.log |
| H-04 | Channel that does synchronous work | Others continue | Whole process stops for that time (in-process code) | FAIL | exp7-availability-target.log |
| H-05 | Slot exhaustion of HTTP API (512) or engine socket (256) by held requests, across organizations | Other org served | Not performed | UNVERIFIED | source: src/owner/server.ts |
