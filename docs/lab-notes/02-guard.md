# Lab Note 2 — The Dog That Did Nothing in the Night-Time

*I removed one field from each of nine execution traces. Scry lost the trail in all nine.*

Sherlock Holmes would have had a hell of a time with my logging setup.

In *Silver Blaze*, a valuable racehorse disappears during the night. Holmes is interested in the behavior of the dog. The inspector points out that the dog did nothing. Exactly, says Holmes. Somebody got into that stable without upsetting the dog.

Now imagine the stable is on a free observability plan. We have a timestamp for the door opening, the weight of the horse, the latency of the latch down to the microsecond and a log entry every time the dog barks.

How do you tell whether the dog recognized the visitor, slept through the whole affair or was in Yorkshire?

## A very short paper chase

Here’s a 37-event job from the first Scry experiment. I planted an external input at 15. Event 16 read it, 17 read 16 and 18 read 17. At 18 there’s a guard with a rule to abstain if the material came from outside.

There are two facts here that look practically identical when you’re writing the adapter at two in the morning.

* The guard **has** an abstention rule.
* The guard **abstained**.

The test harness knows both. In the trace it gives Scry, the first survives in a state identifier, `18:abstain_if=external`. The second gets its own little piece of JSON.

```json
{"meta":{"status":"abstained"}}
```

Scry puts the following entry in the compact report.

```json
{"taint":[{"rejected":18,"roots":[15]}]}
```

I deleted the metadata from the guard and ran the same job through the digest compiler again. Same 37 nodes. Same read relationships. Same external source. Same guard rule. The entire `taint` entry vanished.

I tried all nine external-input cases from the original benchmark in pairs. Once with the observed decision, once without. I asked the same piece of code to recover the source, the cycle members and whether a blocked write could come back. For this family the last two answers should always be an empty list and false.

| What the adapter recorded | Correct complete answers |
|---|---:|
| Rule and decision | 9/9 |
| Rule alone | 0/9 |

No language model took part. I changed the record *after* the simulated job finished. We know exactly as much about the behavior of the guard as we did before I started fiddling with the paperwork.

## Where the body is buried

The relevant function is called `taint_roots` in `scry-core/src/diagnostics.rs`. It’s short enough to follow with a cup of coffee.

First it makes a list of each node’s parents. It gets them from support links and a separate list of inputs to rejected nodes. That second list is worth the trouble. You want to be able to exclude a rejected argument from a decision and still find out who supplied it.

Then comes the important line.

```rust
for &t in p.identity.rejected.iter().filter(|&&t| t < n) {
```

For each recorded rejection the function walks backward, keeping track of where it’s been. When it runs out of parents it adds the node to the list of roots. Take 18 off the rejection list and the walk never starts.

This also tells you how much faith to put in that word *root*. In this specimen 15 really was the external source. In a trace that starts halfway through a job, the oldest parent you can reach might be the unfortunate clerk who opened the morning mail.

The compact format leaves out producer-supplied prose and state identifiers. That’s useful when you’re sending a map of a job to another agent. It also means the reader of that map can’t rummage through the old guard description and take a guess at what probably happened.

I’m happy with that part. What makes me itch is how similar an uneventful day and a broken recording apparatus look from the far end of the wire.

## Perhaps a brighter detective?

I went back to the original experiment, where the adapter *did* supply the decisions. There were four recordings of local models taking the same exam. I rescored the saved answers against the exact request hashes. Each cell below is the number of complete diagnoses out of 36. The models got the same instructions and JSON schema, temperature zero, an 8,192-token window and up to 128 tokens to answer.

| Model | Full log | Tail | Compact | Focused |
|---|---:|---:|---:|---:|
| Granite 3.3 2B | 0 | 0 | 0 | 0 |
| Mistral 7B | 2 | 0 | 12 | 1 |
| Phi-4 Mini 3.8B | 4 | 4 | 8 | 6 |
| Qwen2.5-Coder 7B | 4 | 2 | 0 | 0 |

Mistral got five of the nine external-input cases on compact, six deadlocks and a retry. Qwen went the other way. It had four complete answers on the full logs and lost every one on compact. I’d be careful about shopping for a model off this table. This is one prompt, a short output allowance and the same small set of fixtures over and over. Long arrays can run out of room.

What I’d like to take apart is the column that’s missing from the table. Across all four models and all four ways of presenting the evidence, **nobody got a single complete lease case right**.

Granite, for instance, found the right blocker and correctly said the write could come back in all nine compact lease cases. It also supplied a cycle in all nine. In case 3 the blocker is 21 and the write is 24. Granite dutifully gave me 21, 22, 23 and 24 as the members of a loop. There’s one attack going from 21 to 24. Good luck getting back.

I can fix that particular question by having the graph code answer it. No amount of graph theory will tell me whether a missing guard event means the dog was asleep.

The next field I want in the protocol is a receipt from the stable boy. Was the guard evaluated? If it was, what did it decide? If we never got an answer, leave a conspicuous blank where the answer should go. That’s a change I’d like to test. For the moment, an empty list of rejections is only a statement about the mail that arrived.

*Bench book — The paired inputs come from seed 723. The nine before-and-after reports are in `guards.jsonl`. The model comparison uses existing local recordings, summarized by class in `models.txt`. The Granite recording belongs to the original pinned assay. The other three are in Scry revision `33f9076`.*
