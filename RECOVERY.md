# Recovery

This page says which guide to use. The guides themselves are not repeated here.

| Situation | Guide |
|---|---|
| Crash, power loss, damaged database, somebody got in | `docs/host/RECOVERY.md` |
| Backup and restore step by step, incident playbooks | `docs/platform/OPERATIONS.md` |
| Unknown outcomes: how the journal works | `completion/AIF_EXECUTION_AND_RECOVERY_PROTOCOL.md` |
| Going back to an earlier version of the code | below |

## The cycle
| Step | Done by | State |
|---|---|---|
| Protect | engine | tested here |
| Detect | engine incidents, defense agent (9 patterns), maintenance agent (17 checks) | tested here |
| Contain | defense agent: quarantine, suspend. Kill switch only after a person agrees | tested here |
| Investigate | a person, with the audit and the stored evidence hashes | by hand |
| Recover | backup agent proves that a restore works; a person restores | tested here; encrypted daily backup by the Host Manager; **not off-site unless a folder elsewhere is set** |
| Verify | verifier agent, with separate code | tested here; same author, same computer |
| Harden | signed change proposal, never applied by an agent | tested here |
| Validate | attack drills, sabotage tests | tested here |

## Going back to an earlier version
1. Stop AIF. Make a backup and keep the current database.
2. Check out the earlier tag into a **new** folder. Never move a tag.
3. Database changes only go forward. An older version refuses to start on a newer database, so restore a backup made before the update. That starts the lockdown.
4. Everything after that backup is missing. Compare the outside systems before you lift the kill switch.

## Limits
A restore is not exactly-once. AIF takes over the payments it wrote outside the database (`AIF_ANCHOR_DIR`); without that file it pays nothing until a person has compared with the provider (`docs/platform/IDEMPOTENCY.md`). Other outside actions after the backup are unknown to it. One already under way cannot be recalled.
