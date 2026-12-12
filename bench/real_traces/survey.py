"""Survey Scry's compact digest over a directory of real `scry-trace/1` files.

Scry knows nothing about where the traces came from. To produce them from Summonr:
  summonr scry --out DIR --limit 1000        (top-level runs)
  summonr scry RUN_ID --out DIR/RUN_ID.json  (one run, e.g. a child)

Usage, from the workspace root after `cargo build --release -p scry`:
  python3 bench/real_traces/survey.py DIR [--max-nodes 400] [--scale FILE]

Each digest runs under an 8 GiB address-space limit and a 150 s timeout, because the
persistence pass is superlinear on traces that repeat step titles. `--scale FILE` digests
growing prefixes of one large trace to show that growth. Prints aggregate counts only.
"""

import collections
import glob
import json
import os
import resource
import subprocess
import sys
import tempfile
import time

SCRY = "target/release/scry"


def digest(path, timeout=150):
    def limit():
        resource.setrlimit(resource.RLIMIT_AS, (8 << 30, 8 << 30))

    start = time.time()
    try:
        p = subprocess.run([SCRY, "digest", "--compact", "trace", path], capture_output=True, text=True, timeout=timeout, preexec_fn=limit)
    except subprocess.TimeoutExpired:
        return None, timeout * 1000.0
    return (json.loads(p.stdout) if p.returncode == 0 else None), (time.time() - start) * 1000


def loop_cause(trace, loop):
    """Why a reported loop is there, judged from the trace itself."""
    nodes = trace["nodes"]
    index = {n["id"]: i for i, n in enumerate(nodes)}
    ids = loop.get("nodes") or loop.get("first_nodes") or list(range(loop["span"][0], loop["span"][1] + 1))
    backward = any(index[l["from"]] > index[l["to"]] for l in trace["links"] if l["from"] in index and l["to"] in index)
    if backward:
        return "has a backward link"
    titles = [nodes[i]["title"] for i in ids if i < len(nodes)]
    if len(set(titles)) < len(titles):
        return "repeated step title (iteration or fan-out)"
    if any(l["style"] == "opposes" for l in trace["links"]):
        return "error node linked to the end node"
    return "forward links reconverging"


def main():
    args = sys.argv[1:]
    cap = int(args[args.index("--max-nodes") + 1]) if "--max-nodes" in args else 400
    files = sorted(glob.glob(os.path.join(args[0], "*.json")))
    seen = skipped = crashed = 0
    sizes, times, tokens = [], [], []
    keys = collections.Counter()
    kinds = collections.Counter()
    causes = collections.Counter()
    failed = failed_named = with_loops = 0
    for path in files:
        trace = json.load(open(path))
        n = len(trace["nodes"])
        kinds.update(node.get("kind", "Auto") for node in trace["nodes"])
        if n > cap:
            skipped += 1
            continue
        seen += 1
        d, ms = digest(path)
        if d is None:
            crashed += 1
            continue
        sizes.append(n)
        times.append(ms)
        tokens.append(len(json.dumps(d, separators=(",", ":"))))
        keys.update(k for k in d if k not in ("format", "status", "steps", "active_step", "bay_count", "diagnostics"))
        keys.update("diagnostics." + k for k in d["diagnostics"])
        with_loops += bool(d.get("loops"))
        for loop in d.get("loops", []):
            causes[loop_cause(trace, loop)] += 1
        if trace.get("status") != "proved":
            failed += 1
            refused = [i for i, node in enumerate(trace["nodes"]) if "refused" in node["title"] or "error" in node["title"]]
            text = json.dumps({k: v for k, v in d.items() if k != "active_step"})
            failed_named += any(f"[{i}]" in text or f"n{i}" in text for i in refused) and not d.get("loops")
    sizes.sort()
    times.sort()
    tokens.sort()
    mid = lambda xs: xs[len(xs) // 2] if xs else None
    print(json.dumps(dict(
        files=len(files), digested=seen, skipped_over_cap=skipped, crashed_or_timed_out=crashed,
        nodes=dict(min=sizes[0], median=mid(sizes), max=sizes[-1]) if sizes else None,
        ms=dict(median=round(mid(times), 1), max=round(times[-1], 1)) if times else None,
        compact_bytes=dict(median=mid(tokens), max=tokens[-1]) if tokens else None,
        node_kinds=dict(kinds), sections_present=dict(keys), traces_with_loops=with_loops,
        loop_causes=dict(causes), runs_not_proved=failed, of_those_digest_names_only_the_failing_step=failed_named,
    ), indent=1))
    if "--scale" in args:
        trace = json.load(open(args[args.index("--scale") + 1]))
        for n in (250, 500, 1000, 2000):
            if n > len(trace["nodes"]):
                break
            keep = {x["id"] for x in trace["nodes"][:n]}
            cut = dict(trace, nodes=trace["nodes"][:n], links=[l for l in trace["links"] if l["from"] in keep and l["to"] in keep])
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                json.dump(cut, f)
            d, ms = digest(f.name)
            os.unlink(f.name)
            print(json.dumps(dict(prefix=n, ms=round(ms), finished=d is not None, peak_child_mb=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024)))


if __name__ == "__main__":
    main()
