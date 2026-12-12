# Real traces: first survey

Measured 2026-12-12 with `bench/real_traces/survey.py`. Not part of the published assays or their receipts. `scry-core` was not changed for this survey.

## Why

Every Assay 1 case, and every held-out case, is synthetic. This is the first run of Scry over traces it was not built around: 379 recorded Summonr runs, exported by Summonr as `scry-trace/1`.

## Corpus

| Set | Traces | Steps (min / median / max) | Not successful |
|---|---:|---:|---:|
| Top-level runs (git housekeeping, a bug-hunt benchmark, job launchers) | 206 | 3 / 5 / 21 | 21 |
| Child runs of the bug-hunt benchmark | 173 | 6 / 33 / 4,639 | 5 |

Across all 108,837 steps there are 105,723 plain operations, about 2,200 child-run markers, 142 branch decisions and 36 error events. There is no model-judgement node, no node awaiting approval, no rejected or abstained node and no lease. The model calls in this corpus happen one level further down, in leaf runs that were not exported.

## Findings

1. **No crash on any trace that finished.** All 206 top-level traces and the 123 child traces of up to 385 steps parse and digest. Median 1.2–1.7 ms.

2. **Cost on real traces is far worse than the benchmarks said.** Prefixes of one 4,639-step child run (a 13-step body repeated 355 times):

   | Steps | Compact digest | Peak memory |
   |---:|---:|---:|
   | 250 | 9 ms | 27 MB |
   | 500 | 92 ms | 55 MB |
   | 1,000 | 1.7 s | 380 MB |
   | 2,000 | 37 s | 3.0 GB |

   The whole trace was stopped after four minutes at 6.1 GB. Fifty of the 173 child traces exceed 400 steps and were left out of the digest counts below; ten exceed 4,000. `docs/pressure.md` reports 106 ms for a 4,000-step chain, but that chain has distinct step titles. Here every title recurs 355 times, each recurrence is a state-return edge, and the edges form triangles: time grows roughly with the fourth power of length and memory with the third.

3. **Every loop reported is a false alarm.** 84 of 329 digested traces report loops, 146 loops in all. None is a fault:
   - 123 are repeated step titles: a for-each body, or several child runs of the same ritual in a row. Scry cannot tell iteration from a retry.
   - 17 are an error node linked against the end node, which closes a cycle with the root-to-end link.
   - 6 are forward links reconverging.

   There is no directed cycle, no retry and no deadlock anywhere in the corpus, so the correct output was no loop at all.

4. **Failed runs are not explained.** For the 26 unsuccessful runs the compact digest gives the status and, for 13 of the 21 top-level ones, one of the false loops above. It never names the step that failed, although the trace marks it (an error node with an `opposes` link to the end).

5. **Keystones fire on most successful runs** (257 of 329) and carry no information there: in a straight chain every step is one.

6. **The rest of the digest never fires.** Taint roots, Holds, expiry hazards and tie-breakers need structures this corpus does not contain.

## Reading

- The synthetic corpora overstated the digest. On them it is exact; on these traces its precision for loops is zero and its most developed sections are silent.
- This corpus is a hard case of a particular kind: deterministic pipelines with iteration. It has no free-running agent and no real loop fault, so it measures false alarms and cost, not recall. A corpus of model-driven runs with real retries is still needed to measure recall.
- Three changes follow directly: bound the persistence pass (it must not take minutes or gigabytes on any input); stop treating a repeated title as a return when the repeats are iterations of one body; and report the failing step of a failed run.

## Reproduce

```sh
summonr scry --out /tmp/real/top --limit 1000
cargo build --release -p scry
python3 bench/real_traces/survey.py /tmp/real/top
python3 bench/real_traces/survey.py /tmp/real/children --scale /tmp/real/children/LARGEST.json
```

Child runs are exported one at a time with `summonr scry RUN_ID --out FILE`. The traces themselves are not checked in.
