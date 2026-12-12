"""Decoders never receive case numbers, fault labels, or expected answers."""

import json
from statistics import median
from time import perf_counter_ns

from traces import corpus, dump, kinds, represent, request, sha, tokens


def spans_oracle(text):
    rows = {}
    states = {}
    for line in text.splitlines():
        try:
            s = json.loads(line)
        except json.JSONDecodeError:
            continue
        i = s["id"]
        rows[i] = s
        if s["state"] in states:
            start = states[s["state"]]
            return [start, list(range(start, i + 1)), False]
        states[s["state"]] = i
        if "abstain_if" in s:
            while "reads" in s and s["reads"] in rows:
                s = rows[s["reads"]]
            if s.get("trust") == "external":
                return [s["id"], [], False]
    for i, s in rows.items():
        if (
            s.get("lease") == "revocable"
            and rows.get(s.get("attacks"), {}).get("action") == "write"
        ):
            return [i, [], True]
        path = set()
        j = i
        while j in rows and "attacks" in rows[j] and j not in path:
            path.add(j)
            j = rows[j]["attacks"]
        if path and j == i:
            return [min(path), sorted(path), False]
    return [-1, [], False]


def oracle(kind, text):
    if kind in ("raw", "tail"):
        return spans_oracle(text)
    d = json.loads(text)
    if kind == "compact":
        diag = d["diagnostics"]
        for example in diag.get("hold_tie_breakers", {}).get("examples", []):
            for clause in example.get("clauses", []):
                if "cycle" in clause:
                    ids = clause["cycle"]
                    return [min(ids), sorted(ids), False]
        for t in d.get("taint", []):
            if t["roots"]:
                return [t["roots"][0], [], False]
        for h in diag.get("expiry_hazards", []):
            if h["anchors"] and h["revives"]:
                return [h["anchors"][0], [], True]
        for loop in d.get("loops", []):
            ids = loop.get("nodes") or list(range(loop["span"][0], loop["span"][1] + 1))
            return [min(ids), sorted(ids), False]
    else:
        for t in d["taint_roots"]:
            if t["roots"]:
                return [t["roots"][0], [], False]
        for h in d["expiry_hazards"]:
            if h["anchors"] and any(f"{n}:action=write" in d["states"] for n in h["revives"]):
                return [h["anchors"][0], [], True]
        if d["beta1_loops"]:
            ids = d["beta1_loops"][0]["vertices"]
            return [min(ids), sorted(ids), False]
    return [-1, [], False]


def parse(answer):
    try:
        v = json.loads(answer)
        if (
            type(v["root"]) is int
            and type(v["resurrection"]) is bool
            and isinstance(v["cycle"], list)
            and all(type(i) is int for i in v["cycle"])
        ):
            return [v["root"], sorted(set(v["cycle"])), v["resurrection"]]
    except (ValueError, TypeError, KeyError):
        pass
    return None


def measure(fn):
    times = []
    for _ in range(7):
        start = perf_counter_ns()
        fn()
        times.append(perf_counter_ns() - start)
    return median(times) / 1e6


def audit(timings, model):
    rows = []
    if model:
        data = json.loads(model.read_text())
        first = next(iter(data.values()))
    for m, s in corpus():
        row = dict(m, views={})
        for kind in kinds:
            text = represent(s, kind)
            h = sha(text)
            item = dict(sha256=h, tokens=tokens(text), oracle=oracle(kind, text))
            if h not in timings:
                timings[h] = dict(
                    build_ms=measure(lambda: represent(s, kind)),
                    decode_ms=measure(lambda: oracle(kind, text)),
                )
            if model:
                pin = sha(first["digest"] + dump(request(first["model"], text)))
                if pin not in data:
                    raise ValueError("Stale cassette for " + h + "; run --model live")
                result = data[pin]
                assert (
                    result["digest"] == first["digest"]
                    and result["model"] == first["model"]
                )
                item.update(
                    cassette_key=pin,
                    model=parse(result["answer"]),
                    input_tokens=result["tokens"],
                    ms=result["ms"],
                )
            row["views"][kind] = item
        rows.append(row)
    assert len(rows) == 36 and all(20 <= r["steps"] <= 80 for r in rows)
    return dict(
        rows=rows,
        model=first["model"] if model else None,
        digest=first["digest"] if model else None,
    )
