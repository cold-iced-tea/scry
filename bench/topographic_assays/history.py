import math
import re
import subprocess
from collections import Counter
from functools import lru_cache
from itertools import combinations
from pathlib import PurePosixPath as P

import tree_sitter as ts
import tree_sitter_rust

from traces import core, dump, sha, tokens

parser = ts.Parser(ts.Language(tree_sitter_rust.language()))


@lru_cache(None)
def imports(blob):
    todo = [parser.parse(blob).root_node]
    paths = []
    while todo:
        n = todo.pop()
        if n.type in ("use_declaration", "mod_item"):
            match = re.search(
                r"\b(use|mod)\s+([\w:]+)", n.text.decode(errors="replace")
            )
            if match:
                kind, path = match.groups()
                if kind == "mod" and n.child_by_field_name("body") is not None:
                    continue
                paths.append((kind, path))
                # Resolve the first segment inside grouped imports as well.
                if path.endswith("::"):
                    for item in re.findall(
                        r"(?:\{|,)\s*(\w+)", n.text.decode(errors="replace")
                    ):
                        paths.append((kind, path + item))
        todo.extend(n.named_children)
    return paths


def static(repo, rev, names):
    adj = {f: set() for f in names}
    rs = [f for f in names if f.endswith(".rs")]
    batch = subprocess.run(
        ["git", "-C", repo, "cat-file", "--batch"],
        input="".join(f"{rev}:{f}\n" for f in rs).encode(),
        stdout=-1,
        check=True,
    ).stdout
    offset = 0
    for f in rs:
        header = batch.index(b"\n", offset)
        size = int(batch[offset:header].split()[-1])
        blob = batch[header + 1 : header + 1 + size]
        offset = header + size + 2
        p = P(f)
        base = p.parent if p.stem in ("main", "lib", "mod") else p.with_suffix("")
        root = next((x for x in p.parents if x.name == "src"), p.parent)
        for kind, path in imports(blob):
            parts = path.rstrip(":").split("::")
            start = base
            if parts[0] == "crate":
                start = root
                parts.pop(0)
            elif parts[0] == "self":
                parts.pop(0)
            elif parts[0] == "super":
                while parts and parts[0] == "super":
                    start = start.parent
                    parts.pop(0)
            elif kind == "use":
                crate = parts.pop(0).replace("_", "-")
                start = P("crates") / crate / "src"
                if str(start / "lib.rs") not in adj:
                    start = P(crate) / "src"
                if str(start / "lib.rs") not in adj:
                    continue
                adj[f].add(str(start / "lib.rs"))
            while parts:
                x = start.joinpath(*parts)
                g = next(
                    (a for a in [str(x) + ".rs", str(x / "mod.rs")] if a in adj), None
                )
                if g:
                    adj[f].add(g)
                    break
                parts.pop()
        adj[f].discard(f)
    for f in names:
        for g in sorted(adj[f]):
            adj[g].add(f)
    return adj


def rank(repo, parent, names, seed, events):
    adj = static(repo, parent, names)
    scores = {seed: 1}
    for _ in range(24):
        nxt = Counter({seed: 0.15})
        for f, v in sorted(scores.items()):
            for g in sorted(adj[f] or [seed]):
                nxt[g] += 0.85 * v / max(1, len(adj[f]))
        scores = nxt
    churn = Counter()
    pairs = Counter()
    for event in events:
        files = sorted(event.intersection(adj))
        churn.update(files)
        if len(event) <= 15:
            pairs.update(combinations(files, 2))
    index = {f: i for i, f in enumerate(names)}
    edges = pairs.copy()
    for f in names:
        for g in adj[f]:
            if f < g:
                edges[f, g] += 1
    vector, polys = core(
        dict(
            names=names,
            weights=[1 + math.log1p(churn[f]) for f in names],
            edges=[[index[a], index[b], w] for (a, b), w in sorted(edges.items())],
        )
    )

    def corners(f):
        return {(round(x, 5), round(y, 5)) for x, y in polys[index[f]]}

    boundary = corners(seed)
    scale = max(vector) - min(vector) or 1

    def features(f):
        ghost = 0 if f in adj[seed] else pairs[tuple(sorted([f, seed]))]
        near = int(len(boundary & corners(f)) >= 2)
        gap = abs(vector[index[f]] - vector[index[seed]]) / scale
        return [ghost, near, round(gap, 8)]

    info = {f: features(f) for f in names if f != seed}

    def top(score):
        return sorted((f for f in info if score(f) > 0), key=lambda f: (-score(f), f))[
            :5
        ]

    def geometry(f):
        _, near, gap = info[f]
        return 0.4 * near + 0.25 / (1 + 10 * gap)

    ranks = dict(
        hop=top(lambda f: f in adj[seed]),
        pagerank=top(lambda f: scores.get(f, 0)),
        churn=top(lambda f: churn[f]),
        pairs=top(lambda f: pairs[tuple(sorted([f, seed]))]),
        ghost=top(lambda f: info[f][0]),
        geometry=top(geometry),
        scry=top(lambda f: geometry(f) + math.log1p(info[f][0])),
    )
    return sorted(adj[seed]), ranks, {f: info[f] for f in ranks["scry"]}


def history(repo, head):
    def git(*args):
        return subprocess.check_output(["git", "-C", repo, *args]).decode()

    revs = git("rev-list", "--reverse", "--first-parent", head).splitlines()
    cut = int(0.7 * len(revs))
    events = []
    rows = []
    eligible = 0
    renames = 0
    for i, t in enumerate(revs):
        parent = revs[i - 1]
        args = [parent, t] if i else [t]
        fields = iter(
            git(
                "diff-tree",
                "--root",
                "--no-commit-id",
                "-r",
                "-M",
                "--name-status",
                "-z",
                *args,
            ).split("\0")[:-1]
        )
        changed = set()
        moves = {}
        for status in fields:
            f = next(fields)
            if status.startswith("R"):
                moves[f] = next(fields)
            changed.add(f)
        if i > 0 and i >= cut and 3 <= len(changed) <= 15:
            names = sorted(
                git("ls-tree", "--name-only", "-r", "-z", parent).split("\0")[:-1]
            )
            seeds = sorted(changed.intersection(names))
            if seeds:
                eligible += 1
                if len(rows) < 40:
                    seed = min(seeds, key=lambda f: sha(parent + f))
                    imports, ranks, features = rank(repo, parent, names, seed, events)
                    rows.append(
                        dict(
                            t=t,
                            parent=parent,
                            index=i,
                            seed=seed,
                            new_targets=sorted(changed - set(names)),
                            candidates_sha256=sha(dump(names)),
                            train_events=len(events),
                            targets=sorted(changed - {seed}),
                            imports=imports,
                            ranks=ranks,
                            features=features,
                            tokens={
                                k: tokens(
                                    dump(
                                        dict(
                                            seed=seed,
                                            peers=features if k == "scry" else v,
                                        )
                                    )
                                )
                                for k, v in ranks.items()
                            },
                        )
                    )
        if moves:
            events = [{moves.get(f, f) for f in e} for e in events]
            renames += len(moves)
        events.append({moves.get(f, f) for f in changed})
    return dict(
        head=head,
        total=len(revs),
        cut=cut,
        eligible=eligible,
        renames=renames,
        rows=rows,
    )
