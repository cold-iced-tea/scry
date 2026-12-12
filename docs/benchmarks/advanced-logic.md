# Advanced logic gates engineering report

The feature branch builds on `fix/fidelity-pass` at `2b8d726`. The rebase applied without conflicts. Summonr's language and socket protocol are unchanged. See [the fidelity ledger and equations](../whitepaper-scry-architecture.md#46-advanced-gate-semantics).

## Results by phase

| Phase | Implementation | Regression evidence |
|---|---|---|
| 1 | Six packed planes, tiered bus resolution, signed SCC propagation and expiry latches | 36 K3C pairs, all D7 triples, driver order and collision checks, a shared lease, and an odd signed cycle |
| 2 | Synchronous waves in the explanatory solver and five move kinds | All 512 directed three-node attack graphs against an independent scalar evaluator. Isolated primary subgraphs reproduce the target. Both trace fixtures exercise traversal. A separate case distinguishes delayed backup evidence. |
| 3 | Typed SHA-256 gates, Boolean consensus, packed subcubes, BDD counts and ZDD families | Generated formulas through nine pins, parity, binate tautologies, odd and even cycles, 80-pin count, dual negative tokens, three-element cuts, hash rejection, conflict transitions and two minimum repairs on the coupled case |
| 4 | Quantized trust discount, correlated WBF, cross-family CCF and interval projection | A sweep of 65,535 opinions checks repeated sources, vacuity and tighter thresholds. Opposed near-dogmatic families test conflict and compromise. |
| 5 | CLI, opinion-aware digest, focus and Hold drawings, pressure measurements | A CLI subprocess round trip, headless conflict ring check, expiry through both counterfactual interfaces and replay of the pinned assays |

The workspace test run passed 128 tests. The one ignored release timing probe also passed when run explicitly in release mode. Clippy reported zero warnings. Rendering was checked at the scene-primitive level. Only the local x86-64 host was tested. Cross-architecture identity has not been measured.

## Local pressure results

Seven in-memory samples per column, medians in milliseconds. The fixture conjoins all inputs. The second version removes the first conjunct. The STE column deliberately caps exploration at 32 sweeps. **All four sizes reached the cap and completed by symbolic recount.** The BDD column starts directly with the diagram. Diff times cover the exact matrix kernel, excluding file I/O, process startup and changed cut-set formatting.

| Pins | STE + fallback | BDD | Diff |
|---:|---:|---:|---:|
| 12 | 0.08069 | 0.01016 | 0.04555 |
| 24 | 0.12759 | 0.02411 | 0.12533 |
| 30 | 0.14067 | 0.03043 | 0.17637 |
| 36 | 0.15929 | 0.04001 | 0.23168 |

The two-rail AND took 0.05785 ms per 100,000 words versus 0.18223 ms for the six-plane implementation, including benchmark input and output barriers. The ordinary grounded solver retains its two-rail path. The 29-node `resolve_hold` query took 0.07286 ms, including result encoding. Its 26 uncertain pins feed two mutually attacking statements and one Hold. The answer contains **two alternatives of 14 fixes each**. Diagram size and the number of minimal answers can still grow exponentially. The node ceiling covers the flat arena only.

## Fidelity and handshake

The [regenerated assays](topographic-assays.md) retained the recorded model, timing, trace, phase and history bytes. Only the source manifest and its reference changed. The compact decoder stayed at **36/36** before and after, with **3,849 total, 106.9 mean and 145 maximum** cl100k_base tokens. The 36/36 is deterministic recovery. The replayed Granite joint score is 0/36. The original benchmark has no typed pin annotations, so its token counts do not cover richer Hold reports.

The workspace Summonr release binary exported an eight-node, one-outpost failed run. Scry preserved the failure, and the updated digest localized step 3 after step 2. Crystallization produced two pins. All nine input worlds denied the selected target and self-diff reported zero changes. No private trace is bundled.

## Reproduction

Run from the Scry root. Regeneration requires the pinned Summonr and Scry histories. The final verification also checks the manifest.

```sh
cargo test -j 4 --workspace
cargo clippy -j 4 --workspace --all-targets
cargo test --release -j 4 -p scry-core --test terrain timing -- --ignored
work=$(mktemp -d)
cargo run --release -j 4 -p scry-core --example pressure -- "$work/pressure"
cargo build --release -j 4 -p scry
trace=examples/gate-review.scry-trace.json
target/release/scry digest --compact "$trace"
target/release/scry query explain "$trace" --target verdict --actual
target/release/scry query keystones "$trace" --target owner --max-cut-size 4
target/release/scry crystallize "$trace" --out "$work/review.scry"
target/release/scry verify "$work/review.scry" --exhaustive
sed 's/"non_resurrecting": true/"non_resurrecting": false/' "$trace" > "$work/changed.json"
target/release/scry crystallize "$work/changed.json" --out "$work/changed.scry"
target/release/scry diff "$work/review.scry" "$work/changed.scry"
bench/topographic_assays/run --model replay
bench/topographic_assays/run --verify
```

The sample returns 1 permit, 19 denials, 3 gaps and 4 conflicts. Removing the latch introduces an unlatched `freeze-lease` hazard with zero ordinary input-world changes. Explicit false and loss of a heartbeat are separate experiments. Review both the hazard list and the transition counts.

## Next experiment — Transmutation and crystallization

This is a benchmark design. No revision has been installed or granted authority.

1. Freeze the original ritual hash, exporter revision, evidence hashes, local model digest and request settings. Split by source family and time before fitting a scalar Transmutation candidate. Preserve rejected cases and missing observations.
2. Replay the same held-out records through the original model step, the proposed deterministic replacement in shadow mode and a gate over its typed observations. Keep the original decision and a separately adjudicated K3 reference. Use sample-local opaque IDs and a read-only fixture with no actual write capability.
3. For a small eight-pin policy, enumerate all 6,561 ternary assignments and separately withdraw each attestation, each pair of blockers and every heartbeat. Compare reference K3, scalar evaluation, packed execution and diagram counts. Include a binate tautology, a contradictory pair of reviewers and a missing mandatory Known input.
4. Record the matrix by old and new outcome, zero-impact pins, false permits from unknown, new resurrection witnesses, model calls, tokens, cold compilation and warm median and p95 latency. Report hold frequency alongside accuracy. Hash the artifact and retain an input/output receipt per run.
5. Treat any unreviewed new permit, resurrection through a latched withdrawal or packed/symbolic disagreement as a failed trial. Submit a revision for human review only after examining all changed worlds. A matching artifact hash conveys no Summonr grants.
