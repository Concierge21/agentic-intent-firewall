# Migration verification report, 2026-12-23

**Verdict: the code, history and archives are intact and every tested release reproduces its historical result. The handoff itself was incomplete; this checkpoint completes it.**

This check ran in the original Claude Chat workspace, by the same agent that wrote the code. It is a reproduction, **not an independent verification**, and it does not show that anything has arrived in Claude Code. Run `verify-handoff.sh` there.

## Integrity

| Check | Result |
|---|---|
| 18 checksum lists over the delivered files | All match except one entry (below) |
| 40 zip archives | All readable |
| Batch 7.4 zip | SHA-256 `5d944579…99b15f907a`, as recorded in the baseline tag |
| Session 2 RC2 and Session 3 archives | Outer and inner checksums match; bundles hold complete history; tags point to the recorded commits |
| Git | No damage; 7 tags; the criteria files are unchanged since Session 3 |
| Secrets | None found in all 507 file versions in Git (five known formats, and the owner's address). This is a pattern search, not proof |

## Tests

| Release | Source | Historical | Now | SQLite subset |
|---|---|---|---|---|
| Batch 7.4 | zip | 355 | **355 of 355** | 67 of 67 |
| Session 2 RC2 | bundle | 402 | **402 of 402** | 67 of 67 |
| Session 3 RC1 | bundle | 466 | **466 of 466** | 67 of 67 |
| Platform v1 RC1 | repository | 510 | **510 of 510** | 67 of 67 |
| Host runtime v1 RC1 | zip | 550 | **550 of 550** | 67 of 67 |

## Problems

| # | Problem | State |
|---|---|---|
| 1 | No migration handoff existed. `CLAUDE.md`, `ARCHITECTURE.md`, `ACCEPTANCE_CRITERIA.md`, `SECURITY_FINDINGS.md`, `ENGINEERING_ROADMAP.md` and `PROJECT_STATE.md` were in no commit or archive (only `completion/AIF_MASTER_PROJECT_STATE.md`) | Written now, from existing records. They are new, not transferred |
| 2 | The host runtime zip has no Git history. Moving only that file would lose all of it | This package has a bundle with everything |
| 3 | Ignore rules for `.env`, `*.key`, `*.pem` were lost when the Git baseline was made | Restored |
| 4 | `baseline-7.4` is described as "verbatim" but lacks two fixture databases with their anchors, and has a different `.gitignore` | Known since Session 2 for the databases. Tag not touched; the zip is the true copy |
| 5 | `AIF_BATCH_A_STOP1_U1-migrations.diff` does not match its list: on 2026-11-12 it was overwritten by the output of a secret scan | The original content is safe in `…-migrations-r2.diff`, which has exactly the expected checksum. Nothing changed |
| 6 | 13 older zips are in no checksum list | Readable, but their origin cannot be proven. Recorded from today in `INVENTORY.sha256` |
| 7 | Browser scripts for dashboard 7.3 and 7.4 fail, also on the previous release | Open, first on the roadmap |
| 8 | A protected file named in the code, `criteria-lock.json`, does not exist | Open |

## Not repeated today

- Sabotage tests, latency measurements, the real-agent sandbox runs, older browser runs.
- `completion-s1` and `completion-s2-rc1` suites.
- Working folders and the small AI model used in Session 3 are gone or were never archived. Criterion 14 runs need a new download.
- Windows, Mac, real tunnel, separate device, real providers, several hosts: never tested.

## Checkpoint

Tag `migration-checkpoint-2026-12-23`. No product code, test or criterion changed. Older tags and archives were not touched. Git cannot stop somebody from moving a tag: keep a copy of this package offline and turn on protected tags where the repository is hosted.
