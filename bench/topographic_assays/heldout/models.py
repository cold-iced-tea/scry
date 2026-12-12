"""Score the 36 published Assay 1 cases for every recorded model cassette.

Same cases, prompt, schema and settings as the published run; only the model differs.
Record a cassette first:  OLLAMA_MODEL=<name> python traces.py
Run from bench/topographic_assays:  python heldout/models.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, ".")
from audit import audit  # noqa: E402
from report import diagnosis  # noqa: E402
from traces import kinds  # noqa: E402

out = []
for file in sorted(Path("receipts").glob("live-*.json")):
    data = json.loads(file.read_text())
    try:
        result = audit({}, file)
    except ValueError as error:  # cassette recorded against older prompts
        print(file.name, "skipped:", error)
        continue
    rows = result["rows"]
    for kind in kinds:
        cells, views, invalid, _ = diagnosis(rows, kind, "model")
        by_class = {}
        for row in rows:
            by_class.setdefault(row["fault"], 0)
            by_class[row["fault"]] += row["views"][kind]["model"] == row["truth"]
        out.append(
            dict(
                model=result["model"],
                view=kind,
                root_em=cells[1],
                cycle_f1=cells[2],
                revival_recall=cells[3],
                revival_accuracy=cells[4],
                joint_em=cells[5],
                joint_by_class=by_class,
                invalid=invalid,
                median_ms=round(sorted(v["ms"] for v in views)[len(views) // 2], 1),
            )
        )
Path("heldout", "models.json").write_text(json.dumps(out, indent=1))
for row in out:
    print(json.dumps(row))
