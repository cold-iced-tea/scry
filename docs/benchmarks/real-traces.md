# Real traces: survey, fixes and re-run

Measured 2026-12-12 with `bench/real_traces/survey.py`. Not part of the published assays or their receipts. The first survey ("Findings") ran on `scry-core` as it stood; "After the fixes" is the same corpus on the changed code.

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

## After the fixes

Four changes, each with regression tests in `scry-core/tests/loops.rs` (and two unit tests in `persistence.rs`):

1. **Bounded returns.** Each step gets at most one implicit return chord, to its most recent predecessor with the same state signature, found in linear time; at most 4,096 chords per strand; triangle enumeration is capped. `a_long_repeated_body_is_cheap_and_reports_nothing`, `at_most_one_chord_per_step_however_often_a_state_repeats`, `the_chord_cap_holds`.
2. **What counts as a loop.** A loop must contain a directed cycle of `Opposes` or backward `Supports` links, or a return chord; forward reconvergence and error-to-end links never make one. A repeat is a return only after a failure, when a whole round repeats exactly, or when it is a lone return; otherwise it is a planned iteration. The state signature includes the step's detail and state id, and branch nodes never end a return. The exact rules and their known misses are in the doc comment of `state_returns` and in whitepaper Section 2.2. Tests: `planned_iteration_over_items_is_not_a_loop`, `iteration_stays_quiet_when_some_steps_are_identical_every_round`, `iteration_with_branches_of_different_length_is_not_a_loop`, `duplicate_items_in_an_iteration_are_not_a_stuck_run`, `a_nested_iteration_over_duplicate_items_is_not_a_stuck_run`, `a_failed_item_does_not_turn_the_next_items_into_retries`, `several_children_of_one_kind_are_not_a_loop`, `the_same_operation_on_different_inputs_is_not_a_return`, `forward_links_and_error_shortcuts_never_make_a_loop`; and for what must still be reported, `a_round_repeated_exactly_is_a_loop`, `a_changed_retry_after_a_failure_is_a_loop`, `a_repetition_that_lasts_until_a_failed_run_ends_is_always_a_loop`.
3. **Failing step.** An unsuccessful run carries `failure: {step, after, failed_steps}`. `a_failed_run_names_its_failing_step`.
4. **Diagnostics cost.** Not in the first findings because the persistence pass hid it: the search for two-element cut sets ran a solver pass for every pair of steps, 12.7 s on a 4,638-step chain. Steps that are already single cuts for every verdict are now left out (which changes no result), and the search stops at 20,000 packed runs and says so (`keystone_pairs_truncated`).

| | First survey | After |
|---|---:|---:|
| Traces digested | 329 of 379 (50 too large) | 379 of 379 |
| Traces reporting a loop | 84 | 0 |
| Loops reported | 146 | 0 |
| Unsuccessful runs with a `failure` section | 0 of 26 | 26 of 26 |
| ... naming a failed step | 0 | 25 (one run exhausted its budget; no step failed) |
| Slowest digest | over 4 minutes, stopped | 135 ms (55 ms after the keystone change below) |
| Peak memory of the CLI process | over 6.1 GB, stopped | 37 MB |
| 2,000-step prefix | 37 s, 3.0 GB | 34 ms |

On the largest trace (4,638 steps) the persistence pass takes 1.9 ms, diagnostics 79 ms (0.5 ms after the keystone change below) and the terrain 24 ms. The 37 MB is the whole process, including parsing 1.6 MB of JSON; the persistence pass was not measured separately for memory.

What this does not show:

- **Recall.** The corpus still has no real retry or deadlock, so zero loops is the right answer everywhere and says nothing about faults being found. Recall rests on the synthetic corpora, which were re-scored and did not move (`heldout-assay-1.md`).
- **Independence.** The return rules were refined against this corpus until it was quiet: four rounds, each removing a class of false alarm (sibling children after a failed one, duplicate items, nested duplicate items, a returning step whose template varies). A second real corpus would be the fair test.
- **Keystones on shared outposts.** See below: they still appear on about half the runs.

## Keystones: only non-trivial bottlenecks

In this solver a node holds only if every supporter does, so in a conflict-free pipeline every step is a cut for everything after it. The first survey's keystones, on 307 of 379 runs, included every such step. The digest now lists a node only if it takes part in a dispute, depends on one, or is a premise of an attack, and an outpost only if it feeds nodes with at least two different step templates or feeds such a node (`nontrivial` in `scry-core/src/diagnostics.rs`). Rounds of one template count as one consumer (`rounds_of_one_step_template_are_one_consumer_of_an_outpost`). Tests: `keystones::a_conflict_free_pipeline_has_no_keystones_and_spends_no_pair_search`, `a_shared_outpost_is_a_keystone_and_the_steps_between_are_not`, `a_dispute_and_the_premises_of_its_attack_are_keystones`, `asking_about_one_verdict_still_lists_every_cut`.

| | Before | After |
|---|---:|---:|
| Runs with keystones | 307 of 379 | 186 of 379 |
| ... made only of shared outposts | not measured | 186 |
| `keystone_pairs_truncated` | 0 | 0 |
| Diagnostics pass, 4,638-step trace | 79 ms | 0.5 ms |
| Slowest compact digest (CLI, whole process) | 135 ms | 55 ms |

- The 186 remaining are operations used by two or more steps (for example a `data.*` operation in every round of an iteration). Summonr exports each operation as an outpost, so "this run depends on an operation it uses repeatedly" is reported as a shared bottleneck. That follows the rule as specified; whether it is useful for these traces is doubtful.
- Counting rounds of one template as a single consumer did not change this number. In all 200 traces that have an outpost with two or more consumers, some outpost is used by steps with different titles (one trace uses `git.ahead_behind` in a step named `ff` and a step named `upstream`). The cause is on the producer side: an operation name is exported as an outpost, where an outpost is meant to be a piece of external state. Exporting the operation as the step's kind and keeping outposts for concrete targets (paths, artifacts, leases) would remove these.
- `keystone_pairs_truncated` never fired on this corpus, before or after: the earlier pruning of single cuts had already emptied the pair search on chains. The time went into one solver run per step, which the filter removes.
- On the largest trace the digest is now 29 ms in-process: terrain 24 ms, persistence 2 ms, diagnostics 0.5 ms.

## Reproduce

```sh
summonr scry --out /tmp/real/top --limit 1000
cargo build --release -p scry
python3 bench/real_traces/survey.py /tmp/real/top
python3 bench/real_traces/survey.py /tmp/real/children --scale /tmp/real/children/LARGEST.json
```

Child runs are exported one at a time with `summonr scry RUN_ID --out FILE`. The traces themselves are not checked in.
