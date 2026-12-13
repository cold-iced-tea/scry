# Applied Cybernetics · Scry lab notebook

The newsletter introduction stands on its own. These four manuscripts start the numbered series.

1. [The Geometry of a Black Box](01-geometry.md) follows one wrong answer from the log through the instrument. A good place for the existing Scry screenshot is just above “What the floor knows.” Keep the numbered benchmark case separate from any illustrative policy demo.
2. [The Dog That Did Nothing in the Night-Time](02-guard.md) pairs a missing-field experiment with a four-model comparison.
3. [The Alarm That Was Two Steps Too Early](03-alarm.md) tests the most fragile result in the original draft. Use this one as the standalone experimental excerpt.
4. [The Ghost in the Changelog](04-ghosts.md) puts the repo map up against churn. The city screenshot belongs after the opening wager. A full-history city view is illustrative because prediction uses parent-only file graphs.

## Reproduction

The pinned [assays](../benchmarks/topographic-assays.md) use Scry `2d4ae50`. Revision `33f9076` adds the [held-out check](../benchmarks/heldout-assay-1.md) and three further model recordings without changing the core. The two new experiments and the summaries here are separate from the original SHA-256 manifest. From a checkout containing this directory and those recordings, with the pinned Summonr history available at ~/Work/summonr, run the following in Bash.

```bash
set -euo pipefail
bench/topographic_assays/run --verify
cd bench/topographic_assays
notes=../../docs/lab-notes
for pair in alarm:csv guards:jsonl models:txt
do
  uv run --no-project --with tiktoken==0.14.0 python -B "$notes/${pair%:*}.py" | cmp - "$notes/${pair%:*}.${pair#*:}"
done
python3 "$notes/counts.py"
```

Verification replays recorded inference and timings. The model comparison hashes each reconstructed request against its recording. It makes no new inference requests. The guard test changes only the observation metadata. It measures recovery by the compact decoder, with no change to the underlying job.

Alarm CSV rows are keyed by seed and zero-based case. Steps are one-based. A blank is no preterminal signal. The review controls use the known fixture route and opening ring. The late columns move the links two events downstream. Wide permits a lag of five instead of three. The baseline and the perturbation share each fitted map. The wider window was explored after examining the failures.

## Editorial checks

The Ashby passage appears in the body of [chapter 6](https://ashby.info/Ashby-Introduction-to-Cybernetics.pdf#page=62). The proposed policy compiler is future work. The current solver distinguishes false from stale. The alarm replay uses the maximum prefix score, including assigned directed scores. It does not establish predictive value for persistent homology alone. The display timer supplies no measured frame rate. The paired Git analysis uses the archived file-level predictions, not the desktop layout or the CLI ranking.
