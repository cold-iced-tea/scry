"""Rescore only the four specified local recordings. No model calls."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
from audit import audit
from traces import kinds

for prefix in ("07bd1f17","6577803a","78fad5d1","dae161e2"):
    path, = Path("receipts").glob(f"live-{prefix}*.json")
    result = audit({}, path)
    for kind in kinds:
        exact = {}
        for row in result["rows"]:
            fault = row["fault"]
            exact[fault] = exact.get(fault, 0) + (row["views"][kind]["model"] == row["truth"])
        print(path.stem, result["model"], kind, sum(exact.values()), json.dumps(exact))
