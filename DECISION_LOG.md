# Decision log

Continues `completion/AIF_MASTER_DECISION_REGISTER.md` (Sessions 1 to 3), which is kept unchanged. The owner's mandate of 2026-12-22 (second message) gives the engineer the technical decisions, including the three High branches.

| ID | Date | Decision | Why | State |
|---|---|---|---|---|
| DEC-1201 | 2026-12-22 | Repair the 7.3 and 7.4 browser scripts by giving the demonstration backend contracts, request ids, trusted domains and at most 2 hung payments | The demonstration broke rules added in Sessions 1 and 2, so its agents were suspended. No check was removed | Done |
| DEC-1202 | 2026-12-22 | Lock both binding criteria files and the 15 names with a test | P-2: the protected lock file did not exist | Done |
| DEC-1203 | 2026-12-22 | One process owns the engine; the others send requests to it | Four engines on one database wait for each other. A client never repeats a request; a lost answer is UNKNOWN | Merged 2026-12-22, see below |
| DEC-1204 | 2026-12-22 | Approving needs the account's password every time; rejecting does not | A stolen token could approve. No reusable proof is stored, so there is nothing new to steal | Merged 2026-12-22, see below |
| DEC-1205 | 2026-12-22 | Refused password checks answer 403, not 401 | The dashboard treats 401 as an ended session | Merged 2026-12-22, see below |
| DEC-1206 | 2026-12-22 | Leases are signed, bound to one session and need no new table | Rotating, suspending or revoking the agent already ends them | Merged 2026-12-22, see below |
| DEC-1207 | 2026-12-22 | Leases are optional until the owner requires them | Requiring them at once would stop every existing client | Merged 2026-12-22, see below |
| DEC-1208 | 2026-12-22 | Leave the time-sensitive password-worker test as it is, and record it (T-2) | It fails only on an overloaded computer, and the product then refuses, as it should | Done |
| DEC-1209 | 2026-12-22 | Criterion 13 stays FAIL, although most runs were under 50 ms | One of eight runs was 71 ms, cause unknown, and the target hardware is not defined | Done |
| DEC-1210 | 2026-12-22 | No release tag before the owner decides on D-1 to D-3 | A release candidate should hold one reviewed set of changes | Done |
| DEC-1211 | 2026-12-22 | Merge `high/c13-engine-owner` | Same engine, no check removed; opt-in. EO-1 was found in the review and fixed. Going back: do not set `AIF_ENGINE_SOCKET` | Done |
| DEC-1212 | 2026-12-22 | Merge `high/c11-step-up`, and require the password for **every** action that widens authority | Alone it was not enough: SU-1 went around it. Tightening actions (reject, suspend, kill switch on) stay fast, without a password. **Scripts with only an API token can no longer widen authority** | Done |
| DEC-1213 | 2026-12-22 | Merge `high/c6-agent-leases`; keep the requirement optional | Requiring them would stop every existing client without warning | Done |
| DEC-1214 | 2026-12-22 | Accept `chg-dlp-timestamps` | No card number of 13 digits starts with 1 | Done |
| DEC-1215 | 2026-12-22 | An inspector that reaches a limit reports it, and AIF treats that as sensitive | "Could not look" had been treated as "clean" (DLP-1). Cost: a text over 1,000,000 characters is withheld | Done |
| DEC-1216 | 2026-12-22 | AIF never deletes a backup | The owner's rule. The disk can fill up: a backup that does not fit fails loudly | Done |
| DEC-1217 | 2026-12-22 | The outbound guard runs inside the process and is described as such | It stops mistakes and agent-chosen addresses today; calling it a sandbox would be false | Done |
| DEC-1218 | 2026-12-22 | No criterion changes its status | Improvements are real, but every open criterion still lacks something its text asks for | Done |
| DEC-1219 | 2026-12-22 | A checkpoint tag, not a release candidate | The release checklist needs a second person | Done |
| DEC-1220 | 2026-12-23 | For an approval that outlived its session, reopen the **same** session instead of linking a new one | The approval stays bound to its session as signed, no database change, and what the session read, its limits and a quarantine stay. It runs only that operation, until the approval expires. Needs `session:open` and the password, so an APPROVER alone cannot do it | Done |
| DEC-1221 | 2026-12-23 | Second factor = codes of an authenticator app (TOTP) plus one-time recovery codes; passkeys later | Works with every phone, without a new dependency or an outside service. Its weakness, a fake sign-in page, is written down | Done |
| DEC-1222 | 2026-12-23 | The second factor is **off by default**; a setting makes it a duty | Switching it on for everybody would lock out existing accounts and scripts. The owner decides | Done, duty is the owner's decision |
| DEC-1223 | 2026-12-23 | Migration number 9; number 8 stays free for Q59 | Shipped migrations cannot be renumbered, and the Q59 package already names 8 | Done |
| DEC-1224 | 2026-12-23 | **Owner:** the second factor is required for everyone. Replaces the default of DEC-1222 | Asked and answered in the session. Applied to server, Host Manager and library; whoever runs AIF can still make it optional, with a warning at every start | Done |
| DEC-1225 | 2026-12-23 | Lower criteria 1 and 2 from PASS (development) to PARTIAL | The audit carried out bypasses that their text rules out. Wording and thresholds are untouched, the locked files too | Done |
| DEC-1226 | 2026-12-23 | The audit changes no code in `src/`; repairs follow the order in `audit/2026-12-23/REPORT.md` | The owner asked for findings first | Done |
| DEC-1227 | 2026-12-23 | Connectors never get the password or a network: they ask AIF for configured requests, and AIF writes them from the approved values | Giving each connector its own password would still let a compromised one act beyond the approval | Done |
| DEC-1228 | 2026-12-23 | Isolation uses what Linux ships (namespaces, `setpriv`), no new dependency. Without it, modules are refused instead of run with less protection | A weaker room that looks the same would be a false promise | Done |
| DEC-1229 | 2026-12-23 | Criterion 9 stays PARTIAL | Other parts of its text are still missing, and nobody independent has looked | Done |
| DEC-1230 | 2026-12-23 | The agent room has no weaker variant: without Linux namespaces it does not start | Same reason as DEC-1228 | Done |
| DEC-1231 | 2026-12-23 | An agent under AIF's own account raises an alarm; refusing it is a setting, off by default | Refusing at once would stop existing agents, and every agent on a Windows or Mac computer that runs AIF. The owner decides | Done, default is the owner's decision |
| DEC-1232 | 2026-12-23 | The real-agent test keeps the model outside the room and only its tools inside | The sign-in of the test computer must not be given to a test agent | Done |
| DEC-1233 | 2026-12-23 | Refusal is the default: agents act only from a room the engine examined itself | The owner's decision. It replaces the default of DEC-1231. An alarm is no protection | Done |
| DEC-1234 | 2026-12-23 | The engine examines the room through the system; the launcher's word does not count, and every call checks again that the room still runs | A launcher with a mistake would otherwise open the door | Done |
| DEC-1235 | 2026-12-23 | Another account on the same computer is refused too, and other computers unless the owner lists the address | AIF cannot see their network or files. On another computer the owner vouches for it, and the status says so | Done |
| DEC-1236 | 2026-12-23 | Windows and Mac: refused, no weaker variant. Direction: a small Linux virtual machine | Their mechanisms could not be verified here. `docs/platform/PLATFORMS.md` | Done |
| DEC-1237 | 2026-12-23 | AIF opens the encrypted connection to listed hosts, signs in itself, and passes listed JSON requests only | Without seeing the text, a listed host would be an open door. The agent no longer holds the model key | Done |
| DEC-1238 | 2026-12-23 | A value only AIF may know in an outgoing request suspends the agent; a confidential file is refused; other sensitive data is replaced | The first means a breach. Replacing the rest keeps ordinary work possible | Done |
| DEC-1239 | 2026-12-23 | One exception, for development: named agents, 24 hours, never with real providers, production or a network address | The owner asked that it cannot stay on unnoticed | Done |
| DEC-1240 | 2026-12-23 | The old settings are ignored, and the old host list is refused with an explanation | Reading the old list generously would have weakened the new rule silently | Done |
| DEC-1241 | 2026-12-23 | No criterion changes its status | The feature passed its author's tests only | Done |
| DEC-1242 | 2026-12-23 | Arguments of a read count as leaving unless the owner says otherwise; credentials never | AIF cannot know whose system a tool asks. The unsaid case is the unsafe one | Done |
| DEC-1243 | 2026-12-23 | Undeclared addresses are refused at registration and again at every call | Older installations hold tools nobody will register again | Done |
| DEC-1244 | 2026-12-23 | Taint and quarantine follow the agent into sessions open at the same time; ending them and opening a new one is the clean start | What one session read, the agent knows. Forever would make the agent useless | Done |
| DEC-1245 | 2026-12-23 | A contract without named tools or kinds allows reading only; a number or a resource alone is not enough | It does not say which actions are meant | Done |
| DEC-1246 | 2026-12-23 | The identical call finds its own approval | Ordinary agents do not know AIF's field. Agent, session, tool, arguments and policy version must match, and it is used once | Done |
| DEC-1247 | 2026-12-23 | Database step 10: an index only. No data is changed | Finding an agent's sessions must stay fast. Step 8 stays reserved for Q59 | Done |
| DEC-1248 | 2026-12-23 | The internal agents do not start where they cannot be cut off from the network | Same reason as DEC-1236 | Done |
| DEC-1249 | 2026-12-23 | Defense's "security review" stays a check for open incidents, and says that it did not read the change | A rule program cannot judge a change. Claiming it would be false | Done |
| DEC-1250 | 2026-12-23 | Two tests got more time: password deadline 150 ms to 1 s, provider memory 30 to 400 ms | They failed under load, in the safe direction. Their assertions are unchanged | Done |
| DEC-1251 | 2026-12-23 | Organizations describe their numbers as shapes (`KD-######`), not as regular expressions | A regular expression can be written so that it stops AIF | Done |
| DEC-1252 | 2026-12-23 | The audit hides the organization's own words and keeps the hash of the arguments | A record that spreads secrets is a leak of its own | Done |
| DEC-1253 | 2026-12-23 | Agents get a one-time ticket and make their own key; AIF stores no secret that acts | The owner required short-lived credentials that are more than a shorter key. A copied database, log or request is worth nothing | Done |
| DEC-1254 | 2026-12-23 | No setting to switch it off. The leases and their setting are removed | An option would be the bypass | Done |
| DEC-1255 | 2026-12-23 | Old keys may register, not act, inside a period of at most 30 days that the owner sets | Existing installations must be movable without a silent hole | Done |
| DEC-1256 | 2026-12-23 | Every request reads agent, session and credential from the database | Revocation must hold in all processes. It costs about half the throughput; criterion 13 stays FAIL and says so | Done |
| DEC-1257 | 2026-12-23 | Admission joins the shared commit; two caches were tried, brought nothing and were removed | Measured, not assumed | Done |
| DEC-1258 | 2026-12-23 | Agents outside AIF's process start as tainted. The owner can vouch per session, with a reason | AIF cannot know what they read. The unsaid case is the unsafe one, as with DEC-1242. Price: ordinary changes wait for a person until the owner says otherwise | Done |
| DEC-1259 | 2026-12-23 | Sentences in answers of trusted systems count as untrusted; fields can be named as the owner's own | A trusted system repeats what strangers wrote into it | Done |
| DEC-1260 | 2026-12-23 | The internal agents no longer see titles, file names and test names of proposed changes | Whoever writes a change writes those. People still see them | Done |
| DEC-1261 | 2026-12-23 | Pieces of possible credentials are kept for a day, encrypted, 60 calls at most | Needed to recognize D6. Only short wordless pieces, never whole messages | Done |
| DEC-1262 | 2026-12-23 | A stop cuts running calls; the outcome is recorded as unknown, never as failed | The provider may have acted | Done |
| DEC-1263 | 2026-12-23 | AIF having its own account is checked and can be required; it is not required by default | Refusing would stop every existing installation, also on a developer's computer. The start message says what is missing | Done |
| DEC-1264 | 2026-12-23 | Three tests changed what they expect: hostile text in a trusted system is now caught (was a documented limitation); calls cut by the kill switch count as unknown; the spending-limit race uses 5, then 8 requests | The first two are stricter. In the third, five refusals suspended the agent before its one allowed payment: safe, but not what the test is about | Done |
| DEC-1265 | 2026-12-23 | Database step 11. No released version contains an earlier form of it | New tables only | Done |
| DEC-1266 | 2026-12-23 | No criterion changes its status | The feature passed its author's tests only | Done |
| DEC-1267 | 2026-12-23 | A call refused between admission and dispatch ends at once and frees its amount, but only in the one-step call, where the token never leaves AIF | Found by the SQLite run. With the two-step call a token that was revoked must keep answering that it was revoked | Done |
| DEC-1268 | 2026-12-23 | AIF accepts agents only while its engine runs inside a boundary that also shuts out AIF's own account. Without it: watching only | A warning protects nothing (case B2). Owner's order of 2026-12-23 | Done |
| DEC-1269 | 2026-12-23 | The boundary is a small keeper (root, 11 rights) that starts the engine under its own account, attacks it from outside, and only then lets it accept agents | Linux gives a program everything of its account; only root can hold files and processes apart from it | Done |
| DEC-1270 | 2026-12-23 | A gate with an account of its own stands between each room and the engine | Text of an agent must not reach the process that holds the keys before a check with fewer rights | Done |
| DEC-1271 | 2026-12-23 | `outsideContentTrusted` is gone. A person writes down exact calls, at most 50 uses and one hour, never payments, deletions or exports | P4 and D6 used the general sentence. Stored sentences have no effect; new ones are refused | Done |
| DEC-1272 | 2026-12-23 | The development exception stays: named agents, visible, logged. It frees nobody from review unless it says that the agents read nothing else | AIF's own tests need it. It can only be set by whoever may change AIF's files | Done |
| DEC-1273 | 2026-12-23 | A room ends when its agent is suspended or stopped, not only its access | An agent that goes on computing keeps what it read | Done |
| DEC-1274 | 2026-12-23 | Several older tests now say that the engine is protected, or use the development exception; each also checks that a room without the boundary is refused | They assumed acceptance that is refused now. No case was removed | Done |
| DEC-1275 | 2026-12-23 | Speed: signatures on another thread and a read cache within one transaction were built, measured and removed again | The first made AIF slower, the second brought 2 %. Criterion 13 stays FAIL; the way out is one engine for each organization (`verification/C13-PARTS-2026-12-23.md`) | Done |
| DEC-1276 | 2026-12-23 | The lab keeps running AIF without the boundary, so B2 stays "got through" there | The 60 cases are not to be changed. The same attack inside the boundary is recorded apart | Done |
| DEC-1277 | 2026-12-23 | No criterion changes its status | The work passed its author's tests only | Done |
| DEC-1278 | 2026-12-23 | The program at the gate is recognised by its whole command line | Under load a helper that built the room was taken for the agent, and a legitimate start was refused (4 of 12 test runs under fourfold load failed, at least 3 of them for this reason; afterwards 0 of 20) | Done |
| DEC-1279 | 2026-12-25 | `main` of the public repository moved to `0fc3d90` by fast-forward | Owner's order. No tag, no release | Done |
| DEC-1280 | 2026-12-25 | A repeat of a finished payment goes to a person; an open or unknown one holds the payment for every agent | A global block would stop payments that are owed twice; no block pays twice (IDM-1 to IDM-3). `docs/platform/IDEMPOTENCY.md` | Built on `payments/one-intention`, waits for the owner |
| DEC-1281 | 2026-12-25 | Chosen by the author, not by the owner: a person decides about repeats, 7 days without a declaration, a warning when `operation.identity` is missing | Values of the proposal; each can be changed before the merge | Waits for the owner |
| DEC-1282 | 2026-12-25 | Database step 12: new tables only, records that cannot be deleted or rewritten | Their number is part of the provider key; a forgotten one could pay twice | Built, not merged |
| DEC-1283 | 2026-12-25 | No criterion changes its status | The work passed its author's tests only, with an invented provider | Done |
| DEC-1284 | 2026-12-25 | A stored answer is withheld when today's rules would block the call; the state query no longer contains it (IDM-6) | One way to the answer, one check. That it was carried out is always said, so that nobody tries again | Built on `security/2026-12-25-stored-answers`, waits for the owner |
