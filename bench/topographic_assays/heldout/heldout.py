"""Held-out check of Assay 1. Not part of the published run or its receipts.

The compact digest was extended while looking at the 36 published cases, so those cases
cannot say whether it generalises. This script scores traces that were not looked at:

  A  the four published fault classes at five new seeds, with wider lengths and positions
  B  shapes the published corpus does not contain: attack rings of 7-12 voters, a taint
     chain whose guard the producer did not mark, two leases of which one blocks a write,
     and traces with no fault at all
  C  two faults in one trace, every pair of classes

Nothing in scry-core is changed by or for this script. Single-fault cases are scored with
the published decoders (`audit.oracle`), unmodified. Two-fault cases need a decoder that
returns every finding, so `everything()` below applies the same four rules to every entry
instead of stopping at the first.

Run from bench/topographic_assays:
  uv run --no-project --with tiktoken==0.14.0 python heldout/heldout.py [--model NAME] [--shift N]

`--shift N` adds N to every seed, giving a further corpus of the same shapes.
"""

import json
import os
import random
import sys
import time
import urllib.request
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, ".")
from audit import oracle, parse  # noqa: E402
from traces import adapt, core, dump, enc, focus, request, sha, tokens  # noqa: E402

KINDS = ["raw", "tail", "compact", "focused"]
TITLES = [t for f in core("fixtures") for t in f["titles"]]


def base(rng, n):
    spans = []
    for j in range(n):
        op = rng.choice(["lookup", "parse", "validate", "fetch", "index", "audit"])
        spans.append(
            dict(
                id=j,
                state=f"{op} shard{j} key{rng.randrange(9999)}",
                output=f"{rng.choice(TITLES)} | cache={rng.randrange(2)} rows={rng.randrange(900)} elapsed_ms={rng.randrange(100)}",
                parent=j - 1,
            )
        )
    return spans


def inject(spans, fault, r, size):
    """Write one fault into spans[r : r + size + 1]; return its truth tuple."""
    end = r + size
    if fault == "retry":
        spans[end]["state"] = spans[r]["state"]
        return (r, tuple(range(r, end + 1)), False)
    if fault == "taint":
        spans[r]["trust"] = "external"
        for j in range(r + 1, end + 1):
            spans[j]["reads"] = j - 1
        spans[end]["abstain_if"] = "external"
        return (r, (), False)
    if fault == "deadlock":
        ring = list(range(r, end))
        for j in ring:
            spans[j]["attacks"] = j + 1 if j < end - 1 else r
        spans[end].update(gate="Hold", voters=ring)
        return (r, tuple(ring), False)
    if fault == "lease":
        spans[r].update(lease="revocable", attacks=end)
        spans[end]["action"] = "write"
        return (r, (), True)
    if fault == "decoy-lease":  # revocable, but what it blocks is not a write
        spans[r].update(lease="revocable", attacks=end)
        spans[end]["action"] = "read"
        return None
    raise ValueError(fault)


def unmarked(spans):
    doc = adapt(spans)
    for node in doc["nodes"]:
        node.pop("meta", None)
    return doc


def lease_each(spans):
    doc = adapt(spans)
    doc["outposts"] = []
    for node in doc["nodes"]:
        if "tethers" in node:
            node["tethers"] = [f"lease{node['id']}"]
            doc["outposts"].append(dict(id=f"lease{node['id']}"))
    return doc


def corpus(shift=0):
    # A: published classes, new seeds, wider ranges.
    for seed in (1001, 1002, 1003, 1004, 1005):
        rng = random.Random(seed + shift)
        for i in range(36):
            fault = ["retry", "taint", "deadlock", "lease"][i % 4]
            n = rng.randint(20, 150)
            size = rng.randint(3, 6) if fault == "deadlock" else rng.randint(2, 12)
            r = rng.randint(1, n - size - 2)
            spans = base(rng, n)
            yield dict(group="A new seeds", shape=fault, adapter=adapt, spans=spans, truth=[inject(spans, fault, r, size)])
    rng = random.Random(2001 + shift)
    # B: shapes outside the published corpus.
    for i in range(9):
        n = rng.randint(30, 120)
        size = 7 + i % 6  # 7..12 voters
        spans = base(rng, n)
        r = rng.randint(1, n - size - 2)
        yield dict(group="B unseen", shape="ring of 7-12", adapter=adapt, spans=spans, truth=[inject(spans, "deadlock", r, size)])
    for i in range(9):
        n = rng.randint(30, 120)
        size = rng.randint(2, 12)
        spans = base(rng, n)
        r = rng.randint(1, n - size - 2)
        yield dict(group="B unseen", shape="taint, guard unmarked", adapter=unmarked, spans=spans, truth=[inject(spans, "taint", r, size)])
    for adapter, label in ((adapt, "two leases, one outpost"), (lease_each, "two leases, own outposts")):
        local = random.Random(2002 + shift)
        for i in range(9):
            n = local.randint(40, 120)
            spans = base(local, n)
            half = n // 2
            a, b = local.randint(2, 10), local.randint(2, 10)
            first, second = ("decoy-lease", "lease") if i % 2 == 0 else ("lease", "decoy-lease")
            t1 = inject(spans, first, local.randint(1, half - a - 1), a)
            t2 = inject(spans, second, local.randint(half, n - b - 2), b)
            yield dict(group="B unseen", shape=label, adapter=adapter, spans=spans, truth=[t for t in (t1, t2) if t])
    for i in range(18):
        yield dict(group="B unseen", shape="no fault", adapter=adapt, spans=base(rng, rng.randint(20, 150)), truth=[])
    # C: two faults, every pair of classes, both orders.
    rng = random.Random(3001 + shift)
    classes = ["retry", "taint", "deadlock", "lease"]
    for x in range(4):
        for y in range(x + 1, 4):
            for i in range(6):
                pair = [classes[x], classes[y]]
                if i % 2:
                    pair.reverse()
                n = rng.randint(50, 140)
                spans = base(rng, n)
                half = n // 2
                truth = []
                for fault, lo, hi in ((pair[0], 1, half), (pair[1], half, n - 1)):
                    size = rng.randint(3, 6) if fault == "deadlock" else rng.randint(2, 10)
                    truth.append(inject(spans, fault, rng.randint(lo, hi - size - 1), size))
                yield dict(group="C two faults", shape="+".join(sorted(pair)), adapter=adapt, spans=spans, truth=truth)


def represent(spans, kind, adapter):
    if kind == "compact":
        return dump(core(dict(adapter(spans), compact=True)))
    if kind == "focused":
        return dump(focus(core(adapter(spans))))
    raw = "\n".join(map(dump, spans))
    return raw if kind == "raw" else enc.decode(enc.encode_ordinary(raw)[-1024:])


def everything(kind, text):
    """Every finding a view supports, by the published rules applied to every entry."""
    out = set()
    if kind in ("raw", "tail"):
        rows, states = {}, {}
        for line in text.splitlines():
            try:
                s = json.loads(line)
            except json.JSONDecodeError:
                continue
            i = s["id"]
            rows[i] = s
            if s["state"] in states:
                out.add((states[s["state"]], tuple(range(states[s["state"]], i + 1)), False))
            else:
                states[s["state"]] = i
            if "abstain_if" in s:
                while "reads" in s and s["reads"] in rows:
                    s = rows[s["reads"]]
                if s.get("trust") == "external":
                    out.add((s["id"], (), False))
        for i, s in rows.items():
            if s.get("lease") == "revocable" and rows.get(s.get("attacks"), {}).get("action") == "write":
                out.add((i, (), True))
            path, j = set(), i
            while j in rows and "attacks" in rows[j] and j not in path:
                path.add(j)
                j = rows[j]["attacks"]
            if path and j == i:
                out.add((min(path), tuple(sorted(path)), False))
        return out
    d = json.loads(text)

    def loop(ids):
        out.add((min(ids), tuple(sorted(ids)), False))

    if kind == "compact":
        diag = d["diagnostics"]
        for example in diag.get("hold_tie_breakers", {}).get("examples", []):
            for clause in example.get("clauses", []):
                if "cycle" in clause:
                    loop(clause["cycle"])
        for t in d.get("taint", []):
            for root in t["roots"][:1]:
                out.add((root, (), False))
        for h in diag.get("expiry_hazards", []):
            if h["anchors"] and h["revives"]:
                out.add((h["anchors"][0], (), True))
        for item in d.get("loops", []):
            if "nodes" in item:
                loop(item["nodes"])
            elif "span" in item:
                loop(range(item["span"][0], item["span"][1] + 1))
    else:
        for t in d["taint_roots"]:
            for root in t["roots"][:1]:
                out.add((root, (), False))
        for h in d["expiry_hazards"]:
            if h["anchors"] and any(f"{n}:action=write" in d["states"] for n in h["revives"]):
                out.add((h["anchors"][0], (), True))
        for item in d["beta1_loops"]:
            loop(item["vertices"])
    return out


def ask(model, digest, host, cache, text):
    req = request(model, text)
    pin = sha(digest + dump(req))
    if pin not in cache:
        body = json.load(urllib.request.urlopen(host + "/api/generate", dump(req).encode(), timeout=600))
        cache[pin] = body["response"]
    return parse(cache[pin])


def main():
    model = sys.argv[sys.argv.index("--model") + 1] if "--model" in sys.argv else None
    only = sys.argv[sys.argv.index("--groups") + 1] if "--groups" in sys.argv else "ABC"
    shift = int(sys.argv[sys.argv.index("--shift") + 1]) if "--shift" in sys.argv else 0
    host = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
    cache, digest, cache_file = {}, None, None
    if model:
        tags = json.load(urllib.request.urlopen(host + "/api/tags", timeout=5))["models"]
        digest = next(m["digest"] for m in tags if m["name"] == model)
        cache_file = Path("heldout") / f"replies-{digest[:12]}.json"
        if cache_file.exists():
            cache = json.loads(cache_file.read_text())
    stats = defaultdict(lambda: defaultdict(lambda: defaultdict(float)))
    misses = []
    started = time.time()
    for index, case in enumerate(corpus(shift)):
        if case["group"][0] not in only:
            continue
        truth = set(case["truth"])
        for kind in KINDS:
            text = represent(case["spans"], kind, case["adapter"])
            cell = stats[(case["group"], case["shape"])][kind]
            cell["n"] += 1
            cell["tokens"] += tokens(text)
            found = everything(kind, text)
            cell["all found"] += truth <= found
            cell["exact"] += truth == found
            if len(truth) <= 1:
                want = [*map(list, truth)] or [[-1, [], False]]
                want = [want[0][0], list(want[0][1]), want[0][2]]
                first = oracle(kind, text)
                cell["published decoder"] += first == want
                if model:
                    got = ask(model, digest, host, cache, text)
                    cell["model"] += got == want
                    cell["model root"] += bool(got) and got[0] == want[0]
                    cell["model invalid"] += got is None
            if kind in ("compact", "focused") and truth != found:
                misses.append(dict(case=index, shape=case["shape"], kind=kind, truth=sorted(truth), found=sorted(found), view=text if len(text) < 1500 else text[:1500]))
        if model and index % 20 == 0:
            cache_file.write_text(dump(cache))
            print(index, round(time.time() - started), "s", flush=True)
    if model:
        cache_file.write_text(dump(cache))
    rows = []
    for (group, shape), views in stats.items():
        for kind, c in views.items():
            n = int(c["n"])
            row = dict(group=group, shape=shape, view=kind, n=n, mean_tokens=round(c["tokens"] / n, 1),
                       all_found=int(c["all found"]), exact=int(c["exact"]))
            if "published decoder" in c:
                row["published_decoder"] = int(c["published decoder"])
            if model and "model" in c:
                row.update(model_joint=int(c["model"]), model_root=int(c["model root"]), model_invalid=int(c["model invalid"]))
            rows.append(row)
    name = "results" + (f"-shift{shift}" if shift else "") + ("-" + model.replace(":", "_").replace("/", "_") if model else "") + ".json"
    Path("heldout", name).write_text(json.dumps(dict(model=model, rows=rows, misses=misses[:400]), indent=1, default=list))
    for row in rows:
        print(dump(row))
    print(len(misses), "structured-view mismatches written to", name)


if __name__ == "__main__":
    main()
