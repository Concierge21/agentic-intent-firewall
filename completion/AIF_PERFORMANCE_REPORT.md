# AIF performance report: criterion 13 (Session 3)

**Status proposed: FAIL (measured).** Same-agent measurements on one development host. Not a target-hardware result; not independently reproduced.

## 1. The requirement (Stage 1 decomposition, unchanged)
- Under 50 ms for the defined path under documented workloads.
- p50, p95 and p99 reported.
- Single-process, concurrent and multi-process workloads.
- Realistic SQLite and adapter overhead.
- Throughput, hardware, duration and error rate reported.
- Bottlenecks identified.
- No security control disabled.
- No single-client result offered as proof of scale.

**"Documented workloads"** are the Session 2 matrix run by `bench/latency-s2.ts`, with these rows:
- memory: 1, 8 and 32 concurrent;
- SQLite: 1, 8 and 32 concurrent;
- SQLite with **4 processes × 8 concurrent** on one database file.

## 2. Method (unchanged from Session 2)
- **Benchmark:** `bench/latency-s2.ts`, byte-identical to RC2 (`git diff completion-s2-rc2 HEAD -- bench/latency-s2.ts` is empty). Parameters: `scripts/s3/latency-matrix.sh`.
- **Production defaults:** rate 60/min/agent, loop 5, breaker 5. Requests are spread over enough agents that none is legitimately limited.
- **Durability:** `synchronous=FULL`, WAL, rollback anchor on.
- **Adapters:** simulated at zero latency, so the figures are **AIF overhead only**.
- **Percentiles:** computed over every request. Nothing excluded; percentile code untouched.
- **Host:** 2 vCPU Intel Xeon @ 2.10 GHz, 8 GB, Node v22.23.4, Linux.
- **Before/after control:** host speed differed between Dec 1 and Dec 5. So RC2 was **re-measured on Dec 5**, in a separate worktree, interleaved between two HEAD runs.

## 3. Results, p99 in ms (full rows in the logs)
| Workload | RC2, Dec 1 | RC2, Dec 5 (control) | Session 3, run 1 | Session 3, run 2 | 50 ms met? |
|---|---|---|---|---|---|
| memory 1×1 | 2.00 | 1.15 | 1.77 | 1.16 | yes |
| memory 1×8 | 6.73 | 5.88 | 4.50 | 4.52 | yes |
| memory 1×32 | 21.18 | 9.86 | 18.65 | 11.40 | yes |
| SQLite 1×1 | 12.34 | 7.35 | 7.71 | 7.32 | yes |
| SQLite 1×8 | 71.50 | 44.73 | **18.13** | **24.59** | yes |
| SQLite 1×32 | 208.13 | 153.05 | **45.63** | **43.89** | yes (narrowly) |
| **SQLite 4 processes × 8** | 700–1321 | 702–865 | **80–105** | **73–102** | **NO** |

Throughput, SQLite rows:

| Workload | RC2, Dec 5 | Session 3 |
|---|---|---|
| 1×8 | 255 /s | 709–740 /s |
| 1×32 | 256 /s | 1074–1178 /s |
| 4×8 | about 290 /s total | about 780–825 /s total |

Errors and unexpected denials were **0** in every run, and no request failed closed.

Logs, all in `evidence/session3/`:
- `latency-before-rc2.jsonl` (RC2, Dec 1);
- `latency-before-rc2-rerun-20261205.jsonl` (RC2, Dec 5 control);
- `latency-after-run1-18301b1.jsonl`, `latency-after-run2-18301b1.jsonl` (Session 3).

The Session 3 commits after `18301b1` touch only tests, sandbox scripts and documents; `src/` is identical.

## 4. What changed the numbers (Session 3 code)
- **DEC-S3-02, group commit.** Request-path transactions queued in one event-loop turn share one `BEGIN IMMEDIATE … COMMIT`: one rollback-guard check, prepare and finalize, and one fsync set.
  - No caller is acknowledged before COMMIT returns, and a failed COMMIT rejects every caller.
  - Each caller runs in its own SAVEPOINT, so isolation is serial-equivalent.
- **DEC-S3-03, fine-grained lock acquisition.** SQLite's default busy handler sleeps up to 100 ms and produced 1–1.5 s tails across processes. Lock acquisition now retries every 0.05–0.25 ms, up to the same deadline.
- **DEC-S3-03, read-side freshness gate.** The read-side check is reused within one event-loop turn. The write-side check inside every transaction is unchanged.

## 5. Why the multi-process row still fails (bottleneck analysis, Session 3 resume)
| Measurement | Result | Evidence |
|---|---|---|
| fsyncs per request (SQLite 1×1, strace) | about **9.3**: 3 durable transactions × (anchor prepare + main COMMIT + anchor confirm) | strace -c: 21,388 fsync over 2,300 requests |
| Cost of those fsyncs on this disk | about **33 µs each**, under 1 s per run | same |
| CPU per request, 1×32 single process | about **1.1 ms** | `time`: user + sys 2.56 s / 2,300 requests |
| CPU per request, 4×8 multi-process | about **2.4 ms** (twice) | `time`: 11.6 s CPU over 8.9 s wall, about 1.3 cores |
| Time inside the synchronous group-commit flush, per worker | **83%** of wall time, 12.9 ms per flush; event-loop delay p99 about 50 ms | `profile-sqlite-mp-18301b1.log` (instrumentation hook `scripts/s3/mp-profile-hook.mjs`) |

**Interpretation:**
- SQLite admits one writer at a time across processes.
- Each process's commit invalidates the other processes' page caches, so their next transaction re-reads pages. That is why CPU per request doubles.
- With 32 requests in flight and about 800 requests/s total, Little's law gives a mean latency near 40 ms; the tail is about twice that.
- Meeting p99 under 50 ms for this row on this host would need roughly 1,000+ requests/s with low variance.

**Experiments tried and reverted, no improvement:**

| # | Change | 4×8 p99 | Evidence |
|---|---|---|---|
| E-S3-1 | Non-blocking group-commit lock acquisition: on SQLITE_BUSY, yield to the event loop and let more callers join the batch. Same lock, deadline and durability | 84–99 ms | `latency-experiment-nonblocking-lock-REVERTED.{jsonl,diff}` |
| E-S3-2 | `PRAGMA mmap_size=256MiB` (cheaper page re-reads) | 78–97 ms | `latency-experiment-mmap-REVERTED.jsonl` |
| D-S3-3 (earlier) | Deferred anchor confirmation | no gain; it also broke rollback classification | DEC-S3-04 |

**Rejected because they weaken guarantees (mandate Part 7):**
- `synchronous=NORMAL`;
- acknowledging before COMMIT;
- skipping the anchor protocol;
- removing checks;
- excluding slow requests.

**What would be required** (not built; architectural, and it needs target hardware), either:
- a **single-writer** design, where one process owns the database and the others submit over IPC, so batching spans all callers and caches stay warm; or
- a server database with group commit across connections (for example PostgreSQL).

Either needs its own correctness evidence for the EIJ, the CAS layers and rollback detection before any latency claim. Building one without that would be the "unverified architecture" the mandate forbids.

## 6. Conclusion
- **Single-process durable workloads:** p99 is under 50 ms at 1, 8 and 32 concurrent on this host. 1×32 is narrow (44–46 ms).
- **The documented multi-process workload does not meet 50 ms at p99:** 73–105 ms.
- **Criterion 13: FAIL (measured).**
- Acceptance also needs target hardware and an owner-defined workload (EB-9), and independent reproduction.
