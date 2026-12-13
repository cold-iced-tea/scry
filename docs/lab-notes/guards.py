"""Paired ablation on the nine original external-read chains."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
from traces import adapt, core, corpus, dump
from audit import oracle

for case, spans in corpus():
    if case["fault"] != "taint":
        continue
    doc = adapt(spans)
    guard, = [n for n in doc["nodes"] if "meta" in n]
    result = dict(case=case["case"], truth=case["truth"], guard=guard["id"])
    for mode in ("marked", "omitted"):
        if mode == "omitted":
            assert guard.pop("meta") == {"status": "abstained"}
        view = core(dict(doc, compact=True))
        result[mode] = dict(view=view, answer=oracle("compact", dump(view)))
    print(dump(result))
