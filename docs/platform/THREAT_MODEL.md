# Threat model: the platform layer

The engine's own threat model is `completion/AIF_THREAT_MODEL_AND_RESIDUAL_RISKS.md`. This covers what the internal agents add.

| Threat | Control | What remains |
|---|---|---|
| An internal agent is taken over | grants, contract, per-run limits, key that dies with the run, no file or process access | it can misuse what it holds: defense could suspend up to 3 healthy agents per run |
| Attack text reaches an agent through logs | agents receive codes, ids and counts only | research input is free text, so its session is tainted and its output waits for a person |
| An attacker provokes containment to cause an outage | suspension needs authenticated misbehaviour by that agent; ordinary mistakes stay under the thresholds; limits per run | someone holding an agent's key can get that agent suspended, which is the intended result |
| Slow attack under the thresholds | the cursor moves only when an incident is recorded | patient probing (under 3 in 10 minutes) is not flagged; the engine still refuses each request |
| Maintenance hides a problem | the verifier has its own code and evidence; a vanished check is a failure; no agent can stop another | both run on one host |
| A proposed patch is hostile | static checks, verifier's own test set, copy without network | tests in the patch run as the broker's user and can read its files |
| A test is weakened to get a pass | assertion count, fix-removal check, FAIL cannot be overwritten | subtle weakening can pass; a person reviews medium and high changes |
| The history is rewritten | hash chains; earlier heads remembered in another database | an administrator with both keys and both files can rewrite both; needs a witness on another host |
| The broker itself | small, tested, one class | **it holds the protected instance's signing key and is the most sensitive component** |

## Customer agents on the same computer (2026-12-23)
Rule: an agent acts only from a room AIF has examined. Everything else is refused (`src/isolation.ts`, `src/agent-room/`).

| Threat | Control | What remains |
|---|---|---|
| The agent runs under AIF's account or as administrator and takes the keys | refused at every call; the room has another account, no privileges, none of AIF's files | who already runs under AIF's account needs no agent: the rule protects against wrong setups and agents, not against the owner's account |
| A launcher claims a room that is not one, or a room with a mistake | the engine examines it through `/proc`: account, privileges, filter, network, mounts, open files; the agent starts only after that | the examination covers what it lists; a new kernel feature could open another way |
| The room or its launcher crashes | same process, start time and namespaces are checked at every call; Linux ends the room with the launcher | an action already sent to a provider is not recalled |
| The agent reaches the provider, another host, or the name service directly | no network card in the room; one filter outside it; fixed addresses; private addresses refused | – |
| The agent uses the listed model host to carry data out | exact requests, AIF's own sign-in, JSON only, inspection, size and pace; AIF's secrets suspend the agent | **own words, tiny pieces and unusual codes get through.** Data in the workspace must be data the model provider may see |
| The provider is told to open a connection for the agent | hosted tools, MCP servers and files by address refused by name | a new provider feature with an unknown name; review when the provider changes |
| A program inside the room attacks the kernel | system-call filter, no new namespaces, no privileges | an unknown flaw in what remains; a virtual machine would be stronger |
| A development exception stays on by accident | named agents, 24 hours, not with real providers, production or a network address; visible in five places | – |
| An agent on a listed remote computer | exact address; short-lived credential bound to that address | AIF cannot see that computer. Its isolation is the owner's word |

## Stolen agent credentials (2026-12-23)
Rule: no long-lived secret acts for an agent (`CREDENTIALS.md`).

| Threat | Control | What remains |
|---|---|---|
| Copies a request, a log or the database | proofs count once, for one request, 30 seconds; only hashes and public keys are stored | – |
| Steals the ticket before the agent uses it | ten minutes, one use; the second user ends both and raises an incident | the thief acts until the real agent tries |
| Copies the private key from the launcher | bound to place and session; new key at each renewal; two renewals end both | **from the same place: the agent, until noticed; if the real one is gone, until the session ends (1 hour)** |
| Uses an old key | refused everywhere, recorded | during a migration period of at most 30 days it can register one session at a time |
| Renews to get lost rights back | a renewal reads everything again and only narrows | – |
| Sets the clock back | latest time seen is stored; refused | a clock wrong from the very start is not noticed |
| Puts an old database back | anchor; recovery ends all credentials | whoever has the signing key and all files |
| Acts through a second AIF process or an old main process | every decision reads the shared database | **several computers: not supported, not tested (EB-1)** |

## Content AIF does not see (2026-12-23)
| Threat | Control | What remains |
|---|---|---|
| Instructions in a file or page the agent reads by itself | its session counts as tainted from the start; only calls a person wrote down word for word run without a question, never payments, deletions or exports | the person writes down a call that a stranger wanted |
| Instructions in a trusted system | sentences in answers count as a stranger's | an instruction of four words or fewer that the detector does not know |
| A credential sent in pieces | pieces of one day are put together | the first pieces have left; several agents; disguised pieces |
| The kill switch comes while a call is under way | the connection is cut within about 0.1 s, the result is withheld, the outcome is "unknown" | **the provider may already have acted** |
| A program under AIF's own account | **Linux: the boundary** (`BOUNDARY.md`). AIF's files are out of reach for that account, its process cannot be read, and without the boundary no agent is accepted | root and the kernel; milliseconds while a connector starts; **Windows and Mac have no boundary, so no agents** |
| Agent text attacks the part it talks to (gate, filter) | an account of its own, one connection, no file of AIF, only fingerprints of AIF's keys | it holds this agent's ticket and the password of the listed hosts |
| An agent goes on computing after it was stopped | its room is ended with every process in it, within about two seconds | an agent on another computer: AIF can refuse it, not end it |
