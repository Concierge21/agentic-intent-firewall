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
