"""All measured values come from receipts. No hard-coded score tables."""

from collections import Counter
from math import log2
from statistics import mean, median

from traces import kinds


def table(headers, rows):
    return "\n".join(
        "| " + " | ".join(str(x) for x in row) + " |"
        for row in [headers, ["---"] * len(headers), *rows]
    )


def pct(x):
    return f"{100 * x:.1f}%"


def ratio(a, b):
    return pct(a / b) if b else "—"


def diagnosis(rows, kind, method):
    views = [r["views"][kind] for r in rows]
    n = len(rows)
    root = tp = fp = fn = exact = hit = pos = correct = invalid = 0
    pairs = Counter()
    for row, view in zip(rows, views):
        truth = row["truth"]
        answer = view[method]
        exact += truth == answer
        invalid += answer is None
        a, b, c = answer or [-1, [], None]
        root += a == truth[0]
        tp += len(set(b) & set(truth[1]))
        fp += len(set(b) - set(truth[1]))
        fn += len(set(truth[1]) - set(b))
        hit += truth[2] and c is True
        pos += truth[2]
        correct += truth[2] == c
        pairs[
            row["fault"],
            "unknown" if a < 0 else "lease" if c else "cycle" if b else "source",
        ] += 1
    sizes = [v["tokens"] for v in views]
    # Empirical class MI between ground truth and observable answer shape.
    left = Counter()
    right = Counter()
    for (a, b), count in pairs.items():
        left[a] += count
        right[b] += count
    mi = sum(t / n * log2(t * n / (left[a] * right[b])) for (a, b), t in pairs.items())
    return (
        [
            kind,
            ratio(root, n),
            ratio(2 * tp, 2 * tp + fp + fn),
            ratio(hit, pos),
            ratio(correct, n),
            ratio(exact, n),
        ],
        views,
        invalid,
        mi / mean(sizes),
    )


def trace_section(a, timings):
    rows = a["rows"]
    oracle = []
    model = []
    byclass = []
    for kind in kinds:
        base, v, _, density = diagnosis(rows, kind, "oracle")
        sizes = [x["tokens"] for x in v]
        times = [timings[x["sha256"]] for x in v]
        oracle.append(
            base
            + [sum(sizes), f"{mean(sizes):.1f}", max(sizes), f"{density:.6f}"]
            + [f"{median(x[k] for x in times):.4f}" for k in ("build_ms", "decode_ms")]
        )
        if a["model"]:
            base, v, bad, _ = diagnosis(rows, kind, "model")
            model.append(
                base
                + [
                    bad,
                    sum(x["input_tokens"] for x in v),
                    f"{median(x['ms'] for x in v):.1f}",
                    f"{sum(x['ms'] for x in v) / 1000:.2f}",
                ]
            )
        for mode in ["oracle", "model"] if a["model"] else ["oracle"]:
            byclass.append(
                [kind, mode]
                + [
                    sum(
                        r["truth"] == r["views"][kind][mode]
                        for r in rows
                        if r["fault"] == f
                    )
                    for f in ("retry", "taint", "deadlock", "lease")
                ]
            )
    headings = [
        "View",
        "Root EM",
        "Cycle F1",
        "Revival recall",
        "Revival accuracy",
        "Joint EM",
    ]
    total = (
        len({x["cassette_key"] for r in rows for x in r["views"].values()})
        if model
        else 0
    )
    return f"""## 1. Trace diagnosis

Seed 723 produced {len(rows)} single-fault cases, {min(r["steps"] for r in rows)}–{max(r["steps"] for r in rows)} steps, nine per class. Four cases preserve ordered event titles and a selected three-way attack ring from Raft, Siege, constellation-paradox and Kant. Short fixtures are padded to 20 steps. We isolate that ring and replace other relationships with the common span schema. The other 32 cases use seeded operations, counters and fixture output as distractors. These are controlled fixture adaptations and injections, not production incidents.

A retry repeats an exact state after intervening operations. Its vertices include both endpoints and the intervening interval. A taint chain follows reads from an external source to an abstain_if check. The guard observation is a Leap. A Hold depends on voters in a directed odd or even ring. A revocable evidence outpost anchors an attacker blocking a write. Only the last class is positive for write resurrection. The root is the earliest cycle vertex, external source or revocable attacker. Ground truth comes from construction before adaptation.

* Raw is sorted compact-key JSON Lines with every span. Tail retains the final 1,024 cl100k_base tokens or the entire shorter log. The decoder skips a broken leading line.
* Compact uses the stock scry-digest/1 compact function, which is payload-free: node indices only, no titles or state IDs. It carries loop vertices, open holds, taint roots, expiry hazards and factored hold repairs. Focused is an additional projection of scry-dom/1 retaining three persistence loops, holds, three taint roots, three expiry hazards, six reinstatements, typed state IDs and sixteen transitions. The adapter preserves state titles, reads, votes, attack links, lease tethers and typed guard/source/action states, and marks the fired abstain_if guard as abstained. It supplies no answer labels.
* Raw and tail decoders check repeated states, complete read chains, directed cycles and lease-to-write attacks. Compact decodes cycle clauses, then taint roots, then expiry hazards (anchor and revived node), then the leading loop. Focused does the same from the full DOM and additionally requires the revived node to be a typed write. Taint recovery depends on the producer marking the fired guard as abstained, which the adapter does. These are fixed schema-specific recovery tests, not optimal information bounds.
* Root EM scores node ID. Cycle F1 pools vertex TP, FP and FN over all cases. Revival recall uses nine positives. Accuracy uses all cases. Joint EM requires all three answers. Invalid replies miss joint, root and accuracy and predict no vertices. Signal density is plug-in mutual information in bits between fault class and answer shape (unknown, lease, cycle, source), divided by mean view tokens. This coarse shape merges retries and deadlocks. Small-sample MI is biased and does not measure general semantic information.
* Canonical view bytes are UTF-8 with sorted keys, compact separators and unescaped Unicode. Token counts exclude instructions. Build and decode times are medians across cases of seven warm in-process timings per unique view, including Rust bridge IPC for reductions. Timing is replayed separately from deterministic scores.

### Algorithmic recovery

{table(headings + ["Total tokens", "Mean tokens", "Max", "Bits/token", "Build ms", "Decode ms"], oracle)}

### Ollama

Model `{a["model"]}`, digest `{a["digest"]}`. Temperature 0, seed 723, 8,192 context, 128 generated tokens maximum and a common JSON schema. Same prompt for every view. The cassette keys hash model digest and exact request. {total} distinct requests cover {len(rows) * len(kinds)} logical inputs. Identical inputs share one observation. Input tokens are Ollama prompt_eval_count including prompt/template. Summed request time counts reused observations each time. Wall time includes local HTTP and inference. New inference can vary. The 128-token cap can truncate long arrays. Invalid completions remain in all denominators. A ring can yield real reinstatements but still be a negative example for write resurrection. These are single-model results on a known schema, not blind agent trials.

{table(headings + ["Invalid", "Input tokens", "Median ms", "Total s"], model) if model else "No live or replayed model data."}

### Complete tuples recovered out of nine

{table(["View", "Decoder", "Retry", "Taint", "Deadlock", "Lease"], byclass)}
"""


def repo_scores(rows):
    scores = []
    for name in ("hop", "pagerank", "churn", "pairs", "ghost", "geometry", "scry"):
        hits = hidden_hits = targets = hidden = 0
        for r in rows:
            pred = set(r["ranks"][name])
            actual = set(r["targets"])
            unseen = actual - set(r["imports"])
            hits += len(pred & actual)
            targets += len(actual)
            hidden_hits += len(pred & unseen)
            hidden += len(unseen)
        slots = len(rows) * 5
        scores.append(
            [
                name,
                hits,
                ratio(hits, slots),
                ratio(hits, targets),
                ratio(2 * hits, slots + targets),
                f"{hidden_hits}/{hidden}",
                ratio(hidden_hits, hidden),
                f"{mean(r['tokens'][name] for r in rows):.1f}" if rows else "—",
            ]
        )
    return table(
        [
            "Method",
            "Hits",
            "P@5",
            "R@5",
            "F1",
            "Hidden hits",
            "Hidden R@5",
            "Mean tokens",
        ],
        scores,
    )


def history_section(repos):
    parts = [
        """## 2. Rolling Git prediction

Use reverse first-parent order at pinned heads. Start with floor(0.70 × commit count) events. Score the first 40 eligible later commits per repository, or all if fewer qualify. Never duplicate or borrow training cases. Each event is the diff from its first parent, including merge deltas. Eligible events touch 3–15 paths and have at least one existing seed. Choose the eligible path with smallest SHA-256(parent SHA + path). Only selection of a touched seed and scoring inspect the next diff. Every predictor uses parent-tree files and strictly earlier events. After scoring, fold git -M rename pairs into historical names and append the event. Current renames are predicted under old names. New paths remain in recall denominators despite being impossible candidates. Path reuse can conflate identities.

* Static edges are symmetric approximations from tree-sitter Rust use and mod nodes resolved against the parent tree. Simple crate, self, super, module and workspace paths are supported. Grouped imports are approximate. Macros, re-exports, aliases, nested modules and non-Rust imports can be missed. Hidden means no detected direct adjacency. It does not certify semantic independence.
* Hop ranks direct neighbors. Personalized PageRank runs 24 steps, restart 0.15, returning dangling mass to seed. Churn counts all earlier touches. Pairs counts co-touches in events of at most 15 paths. Ghost uses that count only for hidden peers.
* The benchmark file-level Scry scorer calls core Fiedler and power-diagram routines. Edge weight is co-touch count plus one for static adjacency. Hilbert sites use 1 + ln(1 + churn) weights on a 1,000-square. Neighbors share two vertices rounded to five decimals. Geometry scores 0.4 × neighbor + 0.25 / (1 + 10 × normalized absolute Fiedler gap), with gap rounded to eight decimals. Scry adds ln(1 + ghost). This is an experimental combination of core primitives, not the production CLI ranking. Disconnected spectra and filename locality can confound it.
* Rank positive scores descending, path ties ascending. Missing slots count as misses. Micro precision divides by five slots per seed. Recall divides by all other touched files. F1 is their harmonic mean. Hidden recall restricts targets only. Tokens measure the canonical seed and top-five peer JSON, with ghost, adjacency and gap for Scry. These exclude graph construction and internal working data. Pairs and geometry are ablations. Overlapping histories and small samples preclude significance claims.
"""
    ]
    for name, d in repos.items():
        rows = d["rows"]
        parts.append(f"""### {name}

Head `{d["head"]}`. {d["total"]} first-parent commits, {d["cut"]} warm-up, {d["eligible"]} eligible, {len(rows)} evaluated. {d["renames"]} rename events across history. {sum(len(r["new_targets"]) for r in rows)} unseen target paths.

{repo_scores(rows)}
""")
    return "\n".join(parts)


def phase_section(p):
    runs = p["runs"][p["cut"] :]
    out = []
    for name in ["ceiling", "ridge", "persistence", "combined"]:
        for status in ["all failures", "held", "quarantined"]:
            selected = [
                r
                for r in runs
                if (
                    r["outcome"] != "proved"
                    if status == "all failures"
                    else r["outcome"] == status
                )
            ]
            clean = [r for r in runs if r["outcome"] == "proved"]
            remaining = [
                r["mana"][r["alarms"].get(name, len(r["mana"])) :] for r in selected
            ]
            out.append(
                [
                    name,
                    status,
                    len(selected),
                    sum(bool(x) for x in remaining),
                    f"{mean(map(len, remaining)):.2f}",
                    f"{mean(map(sum, remaining)):.2f}",
                    ratio(sum(name in r["alarms"] for r in clean), len(clean))
                    if status == "all failures"
                    else "—",
                ]
            )
    return f"""## 3. Separatrix lead time

Seed 903 cycles through Qed, Hold and Quarantine for 100 runs. The first 70 alone fit core Hodge on explicit step numbers, state identities and attack edges. The remaining 30 include ten per fate. Lengths are uniform 24–42, 32–50 and 13–24 respectively. Shared intake lasts 8–15 steps, followed by six repeating workflow states. The corresponding route (build, review or inspect) is chosen with probability 0.8 and each alternative with 0.1. Three-vote loops occur with probability 0.16, 0.92 and 0.28 when space allows. Mana costs 2–8 units per step. These outcome-conditioned synthetic distributions intentionally embed signal. They do not establish real-world prediction.

The frozen receipt contains {len(p["fit"]["states"])} canonical states with normalized potential, curl and outcome entropy, and {len(p["fit"]["crossings"])} crossing edges. Only observed training transitions straddling entropy 0.55 in either direction count. Unseen edges never trigger. Potential and curl are fitted diagnostics, not extra alarm inputs. Core persistence is recomputed on each induced prefix with future edges absent. The alarm consumes no held-out outcome. It fires once before the terminal step. The ceiling trips at 30 steps or 150 mana. Combined requires persistence strictly above 0.75 within zero to three steps after crossing. Ridge and persistence alone are ablations.

Savings sum the remaining steps and mana after the first alarm, averaged over every failure including zero for misses. Qed false-positive rate counts any preterminal halt. Savings assume an immediate halt at zero intervention cost. They ignore lost work on false positives.

{table(["Alarm", "Outcome", "Runs", "Caught", "Mean steps saved", "Mean mana saved", "Qed false halts"], out)}
"""
