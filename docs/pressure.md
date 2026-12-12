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
| 1 | 3 | 0.022 | 0.024 | 878 | 880 | 3 | 0.143 |
| 2 | 9 | 0.039 | 0.031 | 932 | 904 | 6 | 0.149 |
| 3 | 27 | 0.119 | 0.040 | 1088 | 934 | 9 | 0.152 |
| 4 | 81 | 0.596 | 0.051 | 1604 | 964 | 12 | 0.156 |
| 5 | 243 | 3.672 | 0.062 | 3416 | 994 | 15 | 0.162 |
| 6 | 729 | 23.872 | 0.076 | 9764 | 1024 | 18 | 0.168 |
| 7 | 2187 | 157.345 | 0.090 | 31664 | 1054 | 21 | 0.173 |
| 8 | 6561 | 1045.039 | 0.107 | 106052 | 1084 | 24 | 0.178 |
| 9 | 19683 | 7294.422* | 0.122 | 355400 | 1114 | 27 | 0.184 |
| 10 | 59049 | >12000* | 0.140 | — | 1144 | 30 | 0.185 |
| 11 | 177147 | >12000* | 0.161 | — | 1174 | 33 | 0.193 |
| 12 | 531441 | >12000* | 0.179 | — | 1204 | 36 | 0.196 |

Drawings count all scene primitives with K enabled. The strut column counts only violet dispute paths. These are CPU layout measurements before GPUI batching. On review-6, K-off layout stayed at 970 drawings and 0.156 ms. K-on layout fell from 1.776 to 0.168 ms. The harness checks every local choice and counts the paths. Connected disputes may still require exponential local search.

## Ensemble

The final run in each batch is review-6. Phase includes both the legacy Ashby field and intrinsic terrain. The graph and mesh column times the latter separately.

| Runs | Steps | Old phase ms | New phase ms | Graph and mesh ms |
|---|---:|---:|---:|---:|
| 16 | 2478 | 2.645 | 1.083 | 0.460 |
| 64 | 9540 | 8.354 | 1.038 | 0.752 |
| 128 | 19126 | 14.861 | 1.602 | 1.156 |
| 256 | 38254 | 27.135 | 2.477 | 1.900 |

The review-3 permutation test shuffles nodes, reverses links and run order, and jitters floor coordinates. The mesh changed. Across 209 states and 369 transitions, the maximum scalar delta was zero at tolerance 1e-6. All crossing flags agreed.

## Compact JSON

Five separate release invocations per command included process startup and loading 255 historical files plus the active trace. Token counts use cl100k_base on stripped stdout. Each query digest matched its compact CLI equivalent. The phase vortex count describes legacy planar peaks. The clause list records independent disputes.

| Review | Compact tokens | Compact ms | Query digest ms | Full DOM tokens | Full DOM ms |
|---|---:|---:|---:|---:|---:|
| 6 | 234 | 50.68 | 50.89 | 41760 | 62.00 |
| 12 | 290 | 51.76 | 50.66 | 47608 | 61.72 |

### Review-6

```json
{"format":"scry-digest/1","status":"held","steps":218,"active_step":{"node_id":217,"state_id":"gate","potential_phi":-0.254,"curl_density":0.0,"basin_fate_entropy":0.949,"crossed_separatrix":true},"ashby_phase":{"runs":256,"qed":127,"hold":65,"quarantine":64,"vortices":1,"gravity_wells":1},"bay_count":8,"diagnostics":{"keystones":{"count":7,"verdicts":[192,193,195,196]},"resurrection_hazards":{"count":20,"targets":["o2","n196","n199"]},"hold_tie_breakers":{"count":729,"gates":1,"examples":[{"hold":217,"total_combinations":729,"clauses":[{"cycle":[199,200,201]},{"cycle":[202,203,204]},{"cycle":[205,206,207]},{"cycle":[208,209,210]},{"cycle":[211,212,213]},{"cycle":[214,215,216]}]}]}}}
```

### Review-12

```json
{"format":"scry-digest/1","status":"held","steps":236,"active_step":{"node_id":235,"state_id":"gate","potential_phi":-0.223,"curl_density":0.0,"basin_fate_entropy":0.949,"crossed_separatrix":true},"ashby_phase":{"runs":256,"qed":127,"hold":65,"quarantine":64,"vortices":1,"gravity_wells":1},"bay_count":8,"diagnostics":{"keystones":{"count":7,"verdicts":[192,193,195,196]},"resurrection_hazards":{"count":38,"targets":["o2","n196","n199"]},"hold_tie_breakers":{"count":531441,"gates":1,"examples":[{"hold":235,"total_combinations":531441,"clauses":[{"cycle":[199,200,201]},{"cycle":[202,203,204]},{"cycle":[205,206,207]},{"cycle":[208,209,210]},{"cycle":[211,212,213]},{"cycle":[214,215,216]},{"cycle":[217,218,219]},{"cycle":[220,221,222]},{"cycle":[223,224,225]},{"cycle":[226,227,228]},{"cycle":[229,230,231]},{"cycle":[232,233,234]}]}]}}}
```
