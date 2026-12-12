"""Replay held-out prefixes against a frozen, canonical state graph."""

import random

from traces import core


def ensemble():
    rng = random.Random(903)
    for i in range(100):
        k = i % 3
        n = rng.randint(*[(24, 42), (32, 50), (13, 24)][k])
        branch = rng.randint(8, 15)
        loop = rng.random() < [0.16, 0.92, 0.28][k]
        # Shared intake then divergent tools. State names are visible at execution.
        route = rng.choices(
            ["build", "review", "inspect"], weights=[[8, 1, 1], [1, 8, 1], [1, 1, 8]][k]
        )[0]
        states = [
            f"intake{j}" if j < branch else f"{route}{(j - branch) % 6}"
            for j in range(n)
        ]
        mana = [rng.randint(2, 8) for _ in states]
        links = []
        if loop and branch + 2 < n:
            links = [
                {
                    "from": str(branch + h),
                    "to": str(branch + (h + 1) % 3),
                    "style": "opposes",
                }
                for h in range(3)
            ]
        yield dict(
            outcome=["proved", "held", "quarantined"][k],
            states=states,
            mana=mana,
            links=links,
        )


def trace(r):
    return dict(
        format="scry-trace/1",
        nodes=[
            dict(id=str(j), state_id=s, title=f"event{j}", step_num=j)
            for j, s in enumerate(r["states"])
        ],
        links=r["links"],
    )


def replay(r, crossings):
    scores = core(dict(stream=True, **trace(r)))
    alarms = {}
    entry = None
    spent = 0
    events = []
    for j, state in enumerate(r["states"][:-1]):
        spent += r["mana"][j]
        if j and (r["states"][j - 1], state) in crossings:
            events.append(j + 1)
            entry = j
        ridge = entry is not None and j - entry <= 3
        persistent = scores[j] > 0.75
        for key, test in dict(
            ceiling=j + 1 >= 30 or spent >= 150,
            ridge=ridge,
            persistence=persistent,
            combined=ridge and persistent,
        ).items():
            if test:
                alarms.setdefault(key, j + 1)
    return dict(scores=scores, alarms=alarms, crossings=events)


def phase():
    runs = list(ensemble())
    model = core(dict(fit=[dict(status=r["outcome"], **trace(r)) for r in runs[:70]]))
    crossings = set(map(tuple, model["crossings"]))
    for r in runs[70:]:
        r.update(replay(r, crossings))
    return dict(runs=runs, fit=model, cut=70)
