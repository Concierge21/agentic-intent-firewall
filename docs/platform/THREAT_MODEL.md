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
| An agent on a listed remote computer | exact address; agent key | AIF cannot see that computer. Its isolation is the owner's word |
