# Criterion 13: engine owner (2026-12-22)

**Status: FAIL, unchanged.** Much better, but not reliably under 50 ms, not on target hardware (EB-9), not independently repeated. High-class change on branch `high/c13-engine-owner`, merged on 2026-12-22 under the owner's mandate.

**Idea.** Four engines on one SQLite file compete for one write lock and invalidate each other's page cache. With `src/owner/` one process runs the unchanged engine; the others send complete agent requests over a Unix socket that only the same account can open. No check, durability step, journal or rollback rule changed.

| 4 processes × 8 requests, SQLite `synchronous=FULL`, rollback anchor on, zero-latency simulated adapters | p99 |
|---|---|
| Four engines on one file, 4 CPUs, 2 runs | 65, 72 ms |
| One engine owner, 4 CPUs, 5 recorded runs | 42, 38, 39, **71**, 47 ms |
| Four engines, pinned to 2 CPUs, 1 run | 83 ms |
| One engine owner, pinned to 2 CPUs, 1 run | **52 ms** |
| One engine owner, 8 clients × 8, 1 run | **71 ms** |

Raw rows: `evidence/2026-12-22/` (the two pinned runs were read from the screen and are not in the files). Latency is measured in the client process, so the socket is included. Zero unexpected results; the audit chain verified after every run. Host: 4 × Xeon 2.10 GHz, Node 22.24.0.

**Limit now.** One thread, about 1,100 requests/s, split between SQL statements (about 40%), durable commits (about 25%) and hashing and inspection. No single statement dominates; the duplicate check uses its index and does not slow down with history (0 to 25,000 rows). The cause of the slow runs is now known, see the end.

**Also gained.** An MCP gateway started with `AIF_ENGINE_SOCKET` no longer needs the signing key or the database.

**Not claimed.** Four engines on one file are as slow as before. Whoever controls the account controls the socket. One host only; this is no step towards Q63.

Reproduce, with nothing else running:
```
node --no-warnings bench/latency-owner.ts
node --no-warnings bench/latency-s2.ts sqlite-mp 8 1000
python3 verification/mutate.py verification/mutants/engine-owner.json
```

## After the merge: where slow runs come from
Six traced runs: p99 54.7, 40.3, 37.4, 47.2, 38.4, 39.1 ms. Slow runs contain single disk syncs of 28 to 31 ms (normally about 1 ms), on top of a
median that one busy thread sets. A larger page cache, memory mapping and later checkpoints gave no reliable gain. Leaving out the last anchor
sync would be faster and was **rejected**: it weakens rollback protection.

Later the same day, old and new code in turns, 4 runs each: old 48.3, 47.8, 53.5, 51.9 ms; new 63.0, 47.4, 53.2, 55.0 ms (highest p99 of the four
clients). The computer was slower than in the morning, for both. The new checks cost about 3% throughput. **Not reliably under 50 ms: FAIL.**
