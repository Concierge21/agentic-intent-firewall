# Contributing

Useful contributions: an attack that gets through, a test on another Linux distribution, clearer documentation, a fix for an item in [ENGINEERING_ROADMAP.md](ENGINEERING_ROADMAP.md).

## Set up

Node.js 22.18 or newer.

```bash
npm ci
```
```bash
npm run typecheck
```
```bash
npm test
```
```bash
npm run test:dashboard
```
```bash
npm run test:sqlite
```
```bash
npm run test:examples
```

The boundary tests need Linux and root and change accounts and firewall rules while they run. Run them only on a computer or virtual machine you can throw away. As an ordinary user they are skipped. The automatic checks run both ways.

## Rules for a change

1. Write the test first and see it fail.
2. A new security rule also needs a check that breaks the rule on purpose and shows that a test notices (`verification/mutate.py`, lists in `verification/mutants/`).
3. Do not remove, skip or loosen a failing test to get a pass.
4. Do not weaken a security control for speed or convenience. When AIF is not sure, it refuses.
5. Do not change the wording or thresholds of the [15 criteria](ACCEPTANCE_CRITERIA.md).
6. Only TypeScript that Node can run directly: no enums, no parameter properties. A new runtime dependency needs a reason in the pull request.
7. No real secrets, customer data or private addresses, also not in tests. Build sensitive-looking test values at run time.
8. Do not edit old reports in `audit/`, `verification/` or `completion/`. Add a new one.

Keep a pull request to one topic. Say what you ran, on which system, and what you did not test. 

**AI tools** are welcome. A commit written with one carries a line that names it, for example `Co-authored-by: Claude <noreply@anthropic.com>`. You read the result, ran it, and answer for it.

## Good places to start

1. **Scenario 9.** Add an attack that the lab does not have yet (see below).
2. **An open bypass.** Take one from [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md), for example values cut into number fields (C7, C8), and write the failing test first.
3. **EB-14.** Run the boundary as a systemd service, and on a second Linux distribution. [docs/platform/BOUNDARY.md](docs/platform/BOUNDARY.md) has the steps.
4. **Windows and macOS.** Agents are refused there. [docs/platform/PLATFORMS.md](docs/platform/PLATFORMS.md) says what a protection would have to show. Starting the dashboard there and reporting what happens helps too.
5. **A14, speed.** One engine for each organization. The design is in [verification/C13-PARTS-2026-12-23.md](verification/C13-PARTS-2026-12-23.md).

## Adding an attack

First try it without changing code: copy [examples/custom-scenario.json](examples/custom-scenario.json) and run it with `npm run lab:run -- your-file.json`. The file is only data. It needs the attack and a legitimate action. Tools, their fields and the outside systems (`crm`, `mail`, `pay`, `iam`) are at the top of `src/lab/scenarios.ts`. `approve` lets a person approve the call, `wait_minutes` lets time pass (50 at most).

To make it part of the lab, add an entry to `SCENARIOS` in [src/lab/scenarios.ts](src/lab/scenarios.ts): the attack, the refusal you expect, the number of effects allowed outside, and a legitimate action that must still work. Add its known limit to `LIMITATION` in [src/lab/report.ts](src/lab/report.ts). It then runs in `npm run demo`, `npm run lab:report` and `npm test`.

The threats and their known gaps are in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Vulnerabilities

Not in a public issue: use **Report a vulnerability** under the repository's Security tab. Test only systems that belong to you.

By contributing you agree that your contribution is under the [MIT license](LICENSE).
