"""Summarize the tracked receipts and the two additional experiments."""
import csv
import json
from collections import Counter
from pathlib import Path

here = Path(__file__).resolve().parent
receipts = here.parents[1] / "bench/topographic_assays/receipts"
rows = json.loads((receipts / "traces.json").read_text())["rows"]
for v in ("compact", "focused"):
    for fault in ("retry", "taint", "deadlock", "lease"):
        pairs = [(x["truth"], x["views"][v]["model"]) for x in rows if x["fault"] == fault]
        print(v, fault, "root, cycle, revival, joint", *(sum(a[j]==b[j] for a,b in pairs)
              for j in range(3)), sum(a==b for a,b in pairs))
for mode in ("marked","omitted"):
    guards = list(map(json.loads, (here / "guards.jsonl").read_text().splitlines()))
    print(mode, sum(g[mode]["answer"] == g["truth"] for g in guards), len(guards))
for repo, data in json.loads((receipts / "history.json").read_text()).items():
    diffs = Counter()
    for r in data["rows"]:
        a,b = [set(r["targets"]).intersection(r["ranks"][k]) for k in ("scry","churn")]
        diffs[len(a)-len(b)] += 1
        if abs(len(a)-len(b)) >= 3:
            print(repo,r["index"],r["seed"],sorted(a),sorted(b))
    print(repo, "hit difference per commit", sorted(diffs.items()))
with (here / "alarm.csv").open() as f:
    rows = list(csv.DictReader(f))
for k in list(rows[0])[4:]:
    hits = Counter(r["outcome"] for r in rows if r[k])
    held = [r for r in rows if r["outcome"]=="held"]
    saved = sum(int(r["steps"])-int(r[k]) for r in held if r[k])
    print(k, hits, "mean saved on Hold", round(saved/len(held),2))
