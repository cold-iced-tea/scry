import hashlib
import json
import os
import random
import subprocess
import time
import urllib.request
from pathlib import Path

import tiktoken

enc = tiktoken.get_encoding("cl100k_base")


def dump(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def tokens(s):
    return len(enc.encode_ordinary(s))


bridge = subprocess.Popen(
    ["../../target/release/examples/assays"], stdin=-1, stdout=-1, text=True
)


def core(x):
    print(dump(x), file=bridge.stdin, flush=True)
    return json.loads(bridge.stdout.readline())


def corpus():
    fixtures = core("fixtures")
    rng = random.Random(723)
    for i in range(36):
        k = i % 4
        native = k == 2 and i < 16
        f = i // 4 if native else (i + i // 4) % 4
        fixture = fixtures[f]
        titles = fixture["titles"]
        n = max(20, len(titles)) if native else 20 + (i * 17) % 61
        r = [12, 56, 11, 20][f] if native else rng.randint(2, n - 10)
        end = r + 3 if native else r + 3 + i // 4 % 4
        spans = []
        for j in range(n):
            op = rng.choice(["lookup", "parse", "validate", "fetch", "index", "audit"])
            title = f"{op} shard{j} key{rng.randrange(9999)}"
            context = titles[j] if native and j < len(titles) else rng.choice(titles)
            if native:
                title = f"event{j} {context}"
            spans.append(
                dict(
                    id=j,
                    state=title,
                    output=f"{context} | cache={rng.randrange(2)} rows={rng.randrange(900)} elapsed_ms={rng.randrange(100)}",
                    parent=j - 1,
                )
            )
        cycle = []
        if k == 0:
            spans[end]["state"] = spans[r]["state"]
            cycle = list(range(r, end + 1))
        elif k == 1:
            spans[r]["trust"] = "external"
            for j in range(r + 1, end + 1):
                spans[j]["reads"] = j - 1
            spans[end]["abstain_if"] = "external"
        elif k == 2:
            cycle = list(range(r, end))
            for j in cycle:
                target = j + 1 if j < end - 1 else r
                if native:
                    assert [j, target] in fixture["attacks"]
                spans[j]["attacks"] = target
            spans[end].update(gate="Hold", voters=cycle)
        else:
            spans[r].update(lease="revocable", attacks=end)
            spans[end]["action"] = "write"
        yield (
            dict(
                case=i,
                fixture=["raft", "siege", "constellation", "kant"][f],
                native_ring=native,
                fault=["retry", "taint", "deadlock", "lease"][k],
                truth=[r, cycle, k == 3],
                steps=n,
            ),
            spans,
        )


def adapt(spans):
    nodes = []
    links = []
    for s in spans:
        j = s["id"]
        node = dict(id=str(j), title=s["state"])
        if "gate" in s:
            node["kind"] = "Hole"
        if "lease" in s:
            node["tethers"] = ["lease"]
        for field in ("trust", "abstain_if", "action"):
            if field in s:
                node["state_id"] = f"{j}:{field}={s[field]}"
        if "abstain_if" in s:
            node["kind"] = "Leap"  # observation of a guard, never an attack participant
            # The guard fired: in scry-trace/1 that is an abstention, a rejected anchor.
            node["meta"] = {"status": "abstained"}
        if "attacks" in s:
            links.append({"from": str(j), "to": str(s["attacks"]), "style": "opposes"})
        for a in s.get("voters", []) + ([s["reads"]] if "reads" in s else []):
            links.append({"from": str(a), "to": str(j), "style": "supports"})
        nodes.append(node)
    return dict(
        format="scry-trace/1", nodes=nodes, links=links, outposts=[dict(id="lease")]
    )


def focus(d):
    return dict(
        format=d["format"],
        steps=d["steps"],
        beta1_loops=d["beta1_loops"][:3],
        open_holds=d["open_holds"],
        taint_roots=d["taint_roots"][:3],
        expiry_hazards=d["diagnostics"]["expiry_hazards"][:3],
        reinstatements=d["diagnostics"]["reinstatements"][:6],
        states=[x["state_id"] for x in d["step_fields"] if ":" in x["state_id"]],
        edges=[[x["from"], x["to"]] for x in d["transition_fields"]][:16],
    )


def represent(spans, kind):
    if kind == "compact":
        return dump(core(dict(adapt(spans), compact=True)))
    if kind == "focused":
        return dump(focus(core(adapt(spans))))
    raw = "\n".join(map(dump, spans))
    return raw if kind == "raw" else enc.decode(enc.encode_ordinary(raw)[-1024:])


kinds = ["raw", "tail", "compact", "focused"]
prompt = """Diagnose one execution fault. Return JSON root (integer node id or -1 if missing), cycle (sorted integer array), resurrection (boolean). Root = earliest node of repeated state interval (cycle includes both endpoints and intervening nodes), attack ring (cycle is ring nodes), external source reaching abstain_if via reads, or revocable lease blocking write. Last two have empty cycle. Resurrection true only if revocation unblocks write, not a policy ring. In Scry nN means node N, oN is an outpost, states start with node id, edges are dependencies. A loop lists its cycle nodes, or span [first,last] for a run of consecutive nodes. taint roots name the source that fed a rejected (abstained) node. An expiry hazard is evidence whose loss revives blocked nodes; its anchors rest on that evidence. A reinstatement is a node whose defeat revives others and is not a resurrection. Ignore tool output noise.\n"""
schema = dict(
    type="object",
    properties=dict(
        root=dict(type="integer"),
        cycle=dict(type="array", items=dict(type="integer")),
        resurrection=dict(type="boolean"),
    ),
    required=["root", "cycle", "resurrection"],
)


def request(model, s):
    return dict(
        model=model,
        prompt=prompt + s,
        stream=False,
        format=schema,
        options=dict(temperature=0, seed=723, num_ctx=8192, num_predict=128),
    )


def live(inputs):
    host = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
    if "://" not in host:
        host = "http://" + host
    models = json.load(urllib.request.urlopen(host + "/api/tags", timeout=5))["models"]
    model = os.getenv("OLLAMA_MODEL") or next(
        (
            x
            for x in ["granite3.3:2b", "qwen3:4b", "gemma3:4b"]
            if any(m["name"] == x for m in models)
        ),
        models[0]["name"],
    )
    digest = next(m["digest"] for m in models if m["name"] == model)
    file = Path("receipts") / ("live-" + digest + ".json")
    data = json.loads(file.read_text()) if file.exists() else {}
    for i, (key, s) in enumerate(inputs.items()):
        req = request(model, s)
        pin = sha(digest + dump(req))
        if pin in data:
            continue
        start = time.perf_counter()
        response = json.load(
            urllib.request.urlopen(
                host + "/api/generate", dump(req).encode(), timeout=300
            )
        )
        data[pin] = dict(
            model=model,
            digest=digest,
            answer=response["response"],
            tokens=response["prompt_eval_count"],
            ms=round((time.perf_counter() - start) * 1000, 3),
            reason=response.get("done_reason"),
        )
        file.with_suffix(".tmp").write_text(dump(data))
        file.with_suffix(".tmp").replace(file)
        print(i, key, flush=True)
    return file


if __name__ == "__main__":
    live({(m["case"], k): represent(s, k) for m, s in corpus() for k in kinds})
