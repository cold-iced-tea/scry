"""Run from bench/topographic_assays with the release assays bridge built."""
import csv
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path.cwd()))
import phase
from traces import core

writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["seed","case","outcome","steps","ceiling","ridge","loop","both","review","review_ring","late_both","late_loop","wide_both","late_wide_both"])
for seed in range(904, 934):
    rng = phase.random.Random(seed)
    with patch.object(phase.random, "Random", return_value=rng):
        runs = list(phase.ensemble())
    fit = core(dict(fit=[dict(status=r["outcome"], **phase.trace(r)) for r in runs[:70]]))
    crossings = set(map(tuple, fit["crossings"]))
    for i, run in enumerate(runs[70:], 70):
        def wide(result):
            return next((j for j, score in enumerate(result["scores"][:-1], 1)
                         if score > .75 and any(0 <= j-c <= 5 for c in result["crossings"])), None)

        original = phase.replay(run, crossings)
        a = original["alarms"]
        states = run["states"]
        review = states.index("review0") + 1 if "review0" in states[:-1] else None
        ring = review + 2 if review and run["links"] and review + 2 < len(states) else None
        # Shift all three links two events later, keeping states, costs and length.
        links = [{**e, **{k: str(int(e[k])+2) for k in ("from","to")}} for e in run["links"]]
        if links and max(int(e["from"]) for e in links) >= len(states):
            links = []
        delayed = phase.replay(dict(run, links=links), crossings)
        b = delayed["alarms"]
        writer.writerow([seed,i,run["outcome"],len(states),a.get("ceiling"),a.get("ridge"),
                         a.get("persistence"),a.get("combined"),review,ring,b.get("combined"),b.get("persistence"),
                         wide(original),wide(delayed)])
