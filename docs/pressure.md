# Pressure measurements

Reproduce with a fresh directory from the workspace root.

```sh
cargo run --release -p scry-core --example pressure -- /tmp/scry-trial
cargo build --release -p scry
target/release/scry query digest /tmp/scry-trial/review-6.json --ensemble /tmp/scry-trial/history
cargo test -p scry-core --test terrain review_three_permutation -- --nocapture
```

## Independent disputes

Release timings are local medians of seven in-memory evaluations of the full inverse audit. Asterisks mark single baseline attempts with a 12-second timeout. Missing drawing counts mean the old solver timed out before layout. Each fixture contains 192 jobs, a two-signer verdict, a contingent action, a pruned argument and one Hold spanning the specified number of independent three-cycles. The generator now emits explicit step numbers.

| Review | Repairs | Old ms | New ms | Old K drawings | New K drawings | New dispute struts | New K layout ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | 3 | 0.022 | 0.026 | 878 | 880 | 3 | 0.144 |
| 2 | 9 | 0.039 | 0.034 | 932 | 904 | 6 | 0.147 |
| 3 | 27 | 0.119 | 0.043 | 1088 | 934 | 9 | 0.152 |
| 4 | 81 | 0.596 | 0.054 | 1604 | 964 | 12 | 0.156 |
| 5 | 243 | 3.672 | 0.067 | 3416 | 994 | 15 | 0.160 |
| 6 | 729 | 23.872 | 0.080 | 9764 | 1024 | 18 | 0.166 |
| 7 | 2187 | 157.345 | 0.094 | 31664 | 1054 | 21 | 0.174 |
| 8 | 6561 | 1045.039 | 0.110 | 106052 | 1084 | 24 | 0.180 |
| 9 | 19683 | 7294.422* | 0.128 | 355400 | 1114 | 27 | 0.183 |
| 10 | 59049 | >12000* | 0.148 | — | 1144 | 30 | 0.185 |
| 11 | 177147 | >12000* | 0.166 | — | 1174 | 33 | 0.191 |
| 12 | 531441 | >12000* | 0.186 | — | 1204 | 36 | 0.195 |

Drawings count all scene primitives with K enabled. The strut column counts only violet dispute paths. These are CPU layout measurements before GPUI batching. On review-6, K-off layout stayed at 970 drawings and 0.156 ms. K-on layout fell from 1.776 to 0.168 ms. The harness checks every local choice and counts the paths. Within one connected dispute the subset search is capped at 4,096 candidate solves (`TIE_SEARCH_BUDGET`); past that the audit returns one verified inclusion-minimal repair, marked `truncated`, instead of every minimum one.

## Ensemble

The final run in each batch is review-6. Phase includes both the legacy Ashby field and intrinsic terrain. The graph and mesh column times the latter separately.

| Runs | Steps | Old phase ms | New phase ms | Graph and mesh ms |
|---|---:|---:|---:|---:|
| 16 | 2478 | 2.645 | 1.079 | 0.465 |
| 64 | 9540 | 8.354 | 1.053 | 0.758 |
| 128 | 19126 | 14.861 | 1.526 | 1.169 |
| 256 | 38254 | 27.135 | 2.713 | 1.917 |

The review-3 permutation test shuffles nodes, reverses links and run order, and jitters floor coordinates. The mesh changed. Across 209 states and 369 transitions, the maximum scalar delta was zero at tolerance 1e-6. All crossing flags agreed.

## Compact JSON

Five separate release invocations per command included process startup and loading 255 historical files plus the active trace. Token counts use cl100k_base on stripped stdout. Each query digest is byte-identical to its compact CLI equivalent. The phase vortex count describes legacy planar peaks. The clause list records independent disputes.

| Review | Compact tokens | Compact ms | Query digest ms | Full DOM tokens | Full DOM ms | Redacted DOM tokens | Redacted DOM ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| 6 | 273 | 52 | 60.97 | 41653 | 61.78 | 39191 | 62.86 |
| 12 | 329 | 51 | 61.26 | 47357 | 62.76 | 44481 | 62.57 |

Before the fidelity pass the compact digests were 234 and 290 tokens and took about 51 ms. They now also carry open Holds, taint roots and expiry hazards with their anchors, and they compute persistence loops (about 0.2 ms on these traces since returns were bounded; the compact figures in the table were re-measured then, the other columns were not), which the old compact path skipped. The loops themselves are not repeated here because every one of them is already spelled out as a `cycle` clause; `loops_total` still counts them. Review-12 is 329 tokens, over the 300-token target.

### Review-6

```json
{"format":"scry-digest/1","status":"held","steps":218,"active_step":{"node_id":217,"potential_phi":-0.254,"curl_density":0.0,"basin_fate_entropy":0.949,"crossed_separatrix":true},"bay_count":8,"loops_total":6,"open_holds":[217],"taint":[{"rejected":198,"roots":[198]}],"diagnostics":{"keystones":{"count":7,"verdicts":[192,193,195,196]},"reinstatements":{"count":19,"targets":["n196","n199","n200"]},"expiry_hazards":[{"outpost":"o2","anchors":[196],"revives":[197]}],"hold_tie_breakers":{"count":729,"gates":1,"examples":[{"hold":217,"total_combinations":729,"clauses":[{"cycle":[199,200,201]},{"cycle":[202,203,204]},{"cycle":[205,206,207]},{"cycle":[208,209,210]},{"cycle":[211,212,213]},{"cycle":[214,215,216]}]}]}},"ashby_phase":{"runs":256,"qed":127,"hold":65,"quarantine":64,"vortices":1,"gravity_wells":1}}
```

### Review-12

```json
{"format":"scry-digest/1","status":"held","steps":236,"active_step":{"node_id":235,"potential_phi":-0.223,"curl_density":0.0,"basin_fate_entropy":0.949,"crossed_separatrix":true},"bay_count":8,"loops_total":6,"open_holds":[235],"taint":[{"rejected":198,"roots":[198]}],"diagnostics":{"keystones":{"count":7,"verdicts":[192,193,195,196]},"reinstatements":{"count":37,"targets":["n196","n199","n200"]},"expiry_hazards":[{"outpost":"o2","anchors":[196],"revives":[197]}],"hold_tie_breakers":{"count":531441,"gates":1,"examples":[{"hold":235,"total_combinations":531441,"clauses":[{"cycle":[199,200,201]},{"cycle":[202,203,204]},{"cycle":[205,206,207]},{"cycle":[208,209,210]},{"cycle":[211,212,213]},{"cycle":[214,215,216]},{"cycle":[217,218,219]},{"cycle":[220,221,222]},{"cycle":[223,224,225]},{"cycle":[226,227,228]},{"cycle":[229,230,231]},{"cycle":[232,233,234]}]}]}},"ashby_phase":{"runs":256,"qed":127,"hold":65,"quarantine":64,"vortices":1,"gravity_wells":1}}
```

## Standalone routines

Printed by the same `pressure` example. Each figure is the median of seven samples; microsecond figures time 200 calls per sample. One machine, one run: treat them as orders of magnitude.

| Fixture | Nodes | Links | β₁ persistence ms | One counterfactual µs | Explain µs | Taint roots µs | Compact digest ms | Redacted digest ms | Watcher µs/event |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| review-1 | 203 | 11 | 0.103 | 3.7 | 2.6 | 0.2 | 0.587 | 0.649 | 0.82 |
| review-6 | 218 | 41 | 0.206 | 4.5 | 3.5 | 0.3 | 0.961 | 1.034 | 0.79 |
| review-12 | 236 | 77 | 0.306 | 5.5 | 4.2 | 0.3 | 1.587 | 1.684 | 0.75 |

A single counterfactual is a full re-solve, not an incremental update; it is cheap because the circuit is small. Before 2026-12-12 the persistence pass took 9 to 12 ms on these fixtures and dominated both digests, because every pair of similar steps was joined and the pairs formed triangles. Each step now gets at most one return chord.

| Plain chain | β₁ persistence ms | Graph + mesh ms |
|---:|---:|---:|
| 250 | 0.101 | 0.310 |
| 1000 | 0.396 | 1.890 |
| 4000 | 1.571 | 18.067 |

| Repeated 13-step body | Nodes | β₁ persistence ms | Loops | Compact digest ms |
|---:|---:|---:|---:|---:|
| 45 rounds | 586 | 0.203 | 0 | 1.094 |
| 360 rounds | 4,681 | 1.655 | 0 | 8.695 |

The repeated body is a planned iteration: the same step titles round after round, each on a different item. It is the shape of the real traces in `docs/benchmarks/real-traces.md`, where a 2,000-step prefix took 37 s and 3 GB before returns were bounded.

Persistence now grows about linearly with trace length on these inputs. The watcher does not run this pass per event. It tests only the cycles an arriving link can close (at most six vertices), which is why its per-event cost stays flat; the full pass runs once for the final digest.

| Modules | Voronoi solve ms | Worst cell area error | Blast radius µs | Spectra for all commits ms |
|---:|---:|---:|---:|---:|
| 12 | 0.179 | 0.0% | 1.5 | 0.219 |
| 60 | 5.461 | 0.5% | 9.9 | 5.931 |
| 240 | 107.786 | 0.1% | 38.9 | 118.517 |

Before the weight refinement was added the same harness measured a worst single cell 5.0, 8.8 and 19.7 times its target area at 12, 60 and 240 modules, with a normalized L1 error near 2%: the total looked fine while the smallest modules were drawn several times too large. A separate probe measured 0.75 s at 600 sites and 5.7 s at 1,500, within 1%. The spectra column is one eigen-solve per commit with each frame warm-started and sign-locked to the previous one; it is computed once and cached, not per rendered frame.

## Not measured

Frame rate, GPU readback time, and memory. The Hodge conjugate-gradient solve needs a number of iterations that grows with the length of the longest chain of states, so a single very long unbranched trace (tens of thousands of states) is slow; the tests exercise 3,000 nodes.
