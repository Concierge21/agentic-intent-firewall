# Reproducible build and verification: completion-s2-rc1

**A development release candidate, not a production release.** Same-agent evidence only; nothing here is independently verified or certified.

## Requirements
- Node.js **22.23.x** (native TypeScript type stripping and `node:sqlite` are used; other versions untested).
- npm 10.9.x. No network access is needed after `npm ci` has populated the cache.
- Linux x86-64 was used for all evidence (2 vCPU, 8 GB).

## From the release archive
```sh
unzip aif-completion-session2-rc1.zip -d aif-s2 && cd aif-s2
sha256sum -c aif-completion-session2-rc1.contents.sha256      # every file in the archive
git clone aif-completion-s2-rc1.bundle aif && cd aif
git checkout completion-s2-rc1
git verify-commit HEAD 2>/dev/null || true                     # commits are not signed; integrity comes from the bundle hash
```

## Build and test
```sh
npm ci                                                        # lockfile pins @modelcontextprotocol/sdk 1.32.2
npx tsc --noEmit -p .                                         # expected: exit 0
node --test --test-timeout=120000 "test/**/*.test.ts"         # expected: 402 tests, 402 pass
npm run test:sqlite                                           # expected: 67 pass
```
Multi-process and chaos tests are timing-sensitive on a loaded 2-vCPU host. A failure there must be investigated, not retried away; see D-S2-6 in `AIF_SESSION_HANDOFF.md` for the one class of intermittent failure found and fixed.

## Mutation
Needs a clean tree; restores each file with `git checkout`:
```sh
AIF_REPO="$PWD" completion/mutate-s2.sh   # expected: 24 KILLED; B01 and B03 SURVIVED (equivalent, DEC-S2-14)
```

## Latency
```sh
node bench/latency-s2.ts       # writes JSON lines; compare with evidence/session2/latency-s2.jsonl
```

## What the build does not include
No credentials, no keys, no provider configuration, no production data. The SQLite tests create temporary databases under the system temp directory and remove only those.
