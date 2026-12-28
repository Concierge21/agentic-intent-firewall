# Operations: health, data quality, recovery, incidents

## Run it
```sh
node src/ops/cycle.ts --demo /tmp/aif-demo --attack     # synthetic instance with two attackers
node src/ops/cycle.ts --config ops.json                 # an existing AIF database
node src/lab/server.ts                                  # attack lab, http://127.0.0.1:8787
```
`ops.json` needs: `dbPath`, `anchorDir`, `targetKeyFile`, `opsKeyFile`, `opsDir`, `orgId`, `reader` (a SECURITY_ANALYST user made for this), `breaker` (a SECURITY_ENGINEER user used only by the approved kill switch), and `keyringDir` when AIF uses a keyring (every install made with `npm start` does: `<home>/keys/ring`). Without it every signature looks altered.

**With the Host Manager (`npm start`) you need none of this:** on Linux it runs the cycle once a day, a minute after the start at the earliest, and shows the result under **Host & access**. Setting: `"agents": { "everyHours": 24 }` in `host/config.json`, 0 = off. Its `ops.json` is `<home>/host/agents/cycle.json`.

Exit code 0: nothing to do. 1: a person is needed (see `needsHuman`). 2: the cycle failed. Suggested schedule: hourly, plus a daily look at `needsHuman`.

**Before the first run on a real instance**, a person approves the baseline (`node src/ops/cycle.ts --config <file> --approve-baseline`; look at the settings and the program version first). Until then, drift is reported as UNCHECKED, not as fine.

## Health and data quality
Each check gives OK, WARN, FAIL or UNCHECKED. A check that crashes is UNCHECKED; a check that disappears since the last report is a failure.

| Question | Check |
|---|---|
| Are records complete and consistent? | `data.references`, `data.completeness`, `storage.integrity` |
| Did anything change without approval? | `config.drift`, `source.drift`, `source.criteria`, `source.dependencies` |
| Do the controls still refuse attacks? | `controls.attack_lab` (8 drills, each with a legitimate request that must pass) |
| Is money in an uncertain state? | `execution.uncertain` |
| Are agents set up too loosely? | `posture.agents` gives findings, not a score |

Known vulnerabilities are not checked by the cycle, because the agents have no network. Run `npm audit` separately (22 December: 0 found in 99 packages).

## Backup and recovery
| Objective | Target | Demo, 22 December |
|---|---|---|
| Data loss at most (RPO) | 24 h | measured since the last **verified** point |
| Time to restore (RTO) | 15 min | well under a second for a tiny database; measure on yours |

Targets are proposals for you to confirm.

**Same machine only.** A recovery point next to the database does not survive losing the machine. Copy points to a separate place with separate credentials, and keep the signing keys somewhere else again: without them a point is useless.

**Restore, by a person:**
1. Stop AIF. Keep the damaged database; it is evidence.
2. Pick the latest point the backup agent marked VERIFIED and the verifier confirmed.
3. An encrypted point (`.aifbak`) needs the backup key: `node src/host/main.ts restore <file>` opens it and does steps 3 and 4. A plain one: copy it to a **new** path, with a new anchor directory.
4. Open it in recovery mode and run `postRestoreLockdown`. The kill switch goes on and every old credential dies.
5. Reconcile every UNKNOWN execution with the provider. **Do not send any of them again first.**
6. Lift the kill switch, then give each agent a new ticket (`CREDENTIALS.md`). Old credentials and tickets do not come back.

## Incident playbooks
| Pattern | The agent does now | You do next |
|---|---|---|
| Prompt injection | quarantines the session | read the source message; open a new session |
| Data leaving (2 or more attempts) | quarantines the session | check what the agent had read |
| Privilege probing (3 in 10 minutes) | suspends the agent | find the cause, reinstate, new ticket |
| Token abuse (2 or more) | suspends the agent | `POST /v1/agents/<id>/compromised`; find out who had the ticket |
| Audit altered | **asks you** for the kill switch | approve or refuse; preserve the database; compare off-host checkpoints |
| Approval abuse, loops, administrator probing, credential guessing | notifies | investigate |

Notices are only queued unless you connect a channel (`onNotify`). It gets only three codes: `HEALTH_CHECK_FAILED`, `RECOVERY_NOT_READY`, `SECURITY_INCIDENT`; anything else an agent writes stays in the journal. Return a promise with the result (`{ delivered, code }`); the agent does not wait for it. The journal then says `notice.delivered`, `notice.failed` or `notice.unknown`; a channel that returns nothing is `unknown`. Nothing is tried again, and at most 32 wait at a time. Emergency stop for the agents themselves: `broker.emergencyStop('ops-owner')`.

**AIF never strikes back.** No tool contacts, scans or disrupts an outside system. Report attackers to their provider or the authorities.
