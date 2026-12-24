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

Keep a pull request to one topic. Say what you ran, on which system, and what you did not test. If an AI tool wrote part of it, say so.

## Adding an attack

Add an entry to `SCENARIOS` in [src/lab/scenarios.ts](src/lab/scenarios.ts): the attack, the refusal you expect, the number of effects allowed outside, and a legitimate action that must still work. It then runs in `npm run demo` and `npm test`.

## Vulnerabilities

Not in a public issue: use **Report a vulnerability** under the repository's Security tab. Test only systems that belong to you.

By contributing you agree that your contribution is under the [MIT license](LICENSE).
