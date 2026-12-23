# The owner's five agents and the ones in the code

2026-12-22. The mandate asks for Sentinel, Recovery, Verifier, Intelligence and Defense. All five exist under older names in `src/ops/`.
The names in the code stay, because the permission table is pinned and the signed journals use them.

| Mandate | In the code | Tested for | Missing |
|---|---|---|---|
| **Sentinel** | Maintenance | drift, stuck executions, altered audit, a check that vanished; an install with a keyring | Known vulnerabilities need the network: use `verification/supply-chain.mjs` |
| **Recovery** | Backup | a real trial restore with eight proofs, damaged files, unknown payments not repeated | Its recovery points stay on this computer (encrypted since 2026-12-23 when the Host Manager runs it). The Host Manager separately makes an encrypted backup every day. It never restores live data; a person does |
| **Verifier** | Verifier | own audit check, own attack tests, a FAIL that a later PASS cannot erase | Same author and computer: **not independent** |
| **Intelligence** | Research | refuses items without a source and invented demand; result held for a person | Cannot browse. It scores what a person collected |
| **Defense** | Active defense | injection, probing, token abuse, data leaving, altered audit, a touched decoy (one is enough) | Slow attacks under the thresholds are not flagged |

Shared rules, each with a test in `test/ops/`: an agent can only ask AIF; it holds only the tools in the table; its key ends with the run; it cannot
approve its own work; a person can stop one or all; it never acts against an outside system.

Since 2026-12-23 the Host Manager runs them once a day (`agents.everyHours`, 0 = off), on Linux, each in a process without network. One that fails does not stop the others.

They are rule-based programs. No language model takes part in any decision.
