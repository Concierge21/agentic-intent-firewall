# AIF: instructions for Claude

AIF (Agentic Intent Firewall) checks what an AI agent is about to do before it happens. TypeScript, run directly by Node 22.18+; SQLite storage; two runtime dependencies.

**Written on 2026-12-23 for the move from Claude Chat to Claude Code.** It did not exist before. Where it disagrees with the owner's own words or with `completion/`, those win.

## Read first
`PROJECT_STATE.md`, `ACCEPTANCE_CRITERIA.md`, `SECURITY_FINDINGS.md`, `ENGINEERING_ROADMAP.md`, `ARCHITECTURE.md`. Then `docs/platform/CHANGE_GOVERNANCE.md` and `docs/host/`.

## Commands
```
npm ci --ignore-scripts
npm run typecheck
npm run build:dashboard
AIF_ANCHOR_DIR=$(mktemp -d) npm test              # complete suite
AIF_ANCHOR_DIR=$(mktemp -d) npm run test:sqlite   # core tests on SQLite
npm start                                         # run AIF on this computer
python3 completion/host/mutate-host.py            # sabotage tests, about 30 minutes; run nothing else meanwhile
```
Host tests need Linux (`/proc`, `openssl`; one uses `unshare`). They have never run on Windows or Mac.

## Owner's rules
Never, without the owner's explicit approval for that action:
- deploy, publish, open a public tunnel, spend money, create accounts or paid infrastructure;
- use production credentials or data, or change an outside provider's account;
- delete or change historical evidence, clean historical secret residue, or overwrite an archive;
- approve a high-risk change, or any decision reserved for the owner or an independent reviewer.

Never at all:
- change, reword or weaken the 15 criteria, or raise a status without the evidence the criterion asks for;
- remove, skip or loosen a failing test to get a pass;
- weaken a security control for speed or convenience;
- claim independent review, certification, production readiness, provider-side exactly-once, restore-safe exactly-once, or immutability of a chain whose key is on the same host;
- print, log or commit secrets. Build sensitive-looking test values at run time. The owner's private email stays out of the repository.

Working habits: no `rm -rf` or wildcard deletion; only delete folders you created. New outputs get new names. Erasable TypeScript only (no enums, no parameter properties).

## How to work
1. Take the first open item in `ENGINEERING_ROADMAP.md` that does not wait for the owner.
2. Branch from the newest checkpoint. Reproduce the problem with a failing test first.
3. Classify the change with `docs/platform/CHANGE_GOVERNANCE.md`. **High** (engine, storage, keys, HTTP, MCP, providers): prepare it completely, then stop for the owner's approval before merging.
4. Make the smallest change. Add negative tests. Break the new rule on purpose and see a test fail.
5. Run typecheck, the complete suite and the SQLite subset in a **clean clone**.
6. Update the state, findings and roadmap files in the same branch. Say what is implemented, tested, and not tested.
7. Commit. Tag a release candidate only after step 5. Never move or delete a tag.

Decide ordinary engineering questions yourself. Ask only for the approvals above. Stop and report when a baseline test fails, a checksum does not match, or evidence contradicts a document.
