# Lab Note 1 — The Geometry of a Black Box

*What would you have to keep from an agent’s execution log to tell whether it was going in circles?*

I would like to lodge a small complaint against the gentleman who asked for better logging. I have tracked him down and he is me.

In the introduction to this newsletter I compared reading an agent trace to the work of a Victorian clerk. I have since discovered that if you give the clerk a larger context window he’ll happily copy the entire ledger into a second ledger and bill you for both.

W. Ross Ashby had a particularly good example of this problem. In [Chapter 6 of *An Introduction to Cybernetics*](https://ashby.info/Ashby-Introduction-to-Cybernetics.pdf#page=62), he gives an astrophysicist a cluster of twenty thousand stars. Our beginner wants to know what the cluster will do. Very well. Here are the trajectories of all twenty thousand stars, in several volumes of numerical tables.

It turns out the poor bastard wanted to know whether the thing was going to draw itself into a ball or spread out into a disc.

A little further down the page Ashby wonders whether a psychologist studying a black box as complicated as a brain might devise a “topological” way of getting at the particular thing he wanted to know.

I’ve been building a piece of equipment called Scry to try this on a considerably less mysterious object. I have a list of things an agent did, in order, and a question about the shape of that list.

Did it get anywhere?

## Exhibit A, in which the culprit is number 19

Here’s the first specimen in the test drawer. Twenty events numbered 0 through 19. At event 13 the agent lands back in exactly the state it occupied at 10. I arranged for this to happen, which is a lovely advantage of doing science on an imaginary agent.

I gave a little local model, IBM’s Granite 3.3 2B, a compact description of the run and asked it three questions. Where did the trouble start? Which events belong to the loop? Would withdrawing a piece of evidence unblock a write?

Here’s its answer, with the JSON tidied up.

```json
{"root":19,"cycle":[10,11,12,13],"resurrection":false}
```

I have a certain affection for this answer. It has drawn a perfect chalk outline around the scene of the crime and arrested a man six houses down the street.

The instructions defined the root of a retry as the earliest event in the interval. Once you have that array, the remaining detective work is taking its first element.

Which raises an awkward question about the division of labor around here. How did the array get into the little description I handed Granite?

## A diamond is a perfectly respectable shape

Suppose a job opens a file at A, checks the types at B and runs the tests at C. At D it collects both reports.

```text
       B
     ↗   ↘
    A     D
     ↘   ↗
       C
```

Take the arrowheads off and you can walk all the way around the block. Put them back and you can’t even get home from D.

This is a nuisance if, like me, you’ve just gone to the trouble of wiring algebraic topology into your debugging equipment. The first Betti number, β₁, counts independent one-dimensional holes. With these four edges and nothing filling the middle, we have one. We also have a job that went about its business in an entirely sensible manner.

Scry keeps two accounts of loops. They share a display, so it’s worth knowing which instrument you’re reading.

**The first keeps the arrows.** Scry follows attacks between arguments and support links pointing backward in the trace. It searches for directed cycles up to six vertices long. A backward support also gives it an interval, handy when a proof tactic has obligingly returned us to the very same normalized goal.

I gave these shapes scores. A retry interval gets 0.78, a mutual attack gets 0.86, a ring of three through six gets 0.94. I could have called them small, medium and large and saved myself some trouble explaining the decimal places. **I picked those numbers.** A reading of 0.94 tells you which rule fired. It says nothing about a 94 percent chance of failure.

**The second account can do without a return address.** A log can march forward quite punctually while the work goes nowhere. Scry makes sets of words from the titles, tactics and goal states, then compares events at least two positions apart. For sets A and B the distance is

$$
d_J(A,B)=1-\frac{|A\cap B|}{|A\cup B|}.
$$

Two identical nonempty sets give zero. Below 0.48 we draw a chord between the events. Imagine starting with the ordinary sequence of steps laid out in string, then gradually adding these shortcuts, closest matches first. A chord can close a loop. Later, triangles can fill it in.

There’s a little bit of clockwork here I like. A state-return chord enters at the larger of its distance and 0.05. A triangle has to wait for all three edges and for a delay determined by the distance between its first and last events. For a trace of length *n* and endpoints *u* and *w*, that extra threshold is

$$
0.35\,\frac{\ln(1+w-u)}{\max(1,\ln(1+n))}.
$$

A triangle containing an opposition edge stays open. Elsewhere, the solver takes the latest of the thresholds, capped at 0.92. It works over ℤ₂, where an edge appearing twice cancels. Lay two triangular tiles together and their shared edge disappears from the boundary. The outside of the pair is still there.

The solver records when a hole appears and when it fills. For an unpaired chord the implementation uses a fallback death value of 0.65. You can inspect all this in `scry-core/src/persistence.rs`.

The two accounts have different jobs. The live watcher can interrupt on a short directed cycle while the job is running. The fuller examination of similarities and holes happens in the digest. A seven-member committee can therefore get past the live cycle search. A useful fact about the instrument, and possibly the first practical argument I’ve heard for a seven-member committee.

## What the floor knows

If you ran the same job a hundred times you could put a dent in the floor everywhere a successful run came to rest. After a while you’d have a nice little relief map of where the jobs wound up.

Now send a hundred jobs around A → B → C → A. Give each road a hundred trips. Every town has exactly as much traffic coming in as going out. A survey of net arrivals will report an exceptionally quiet afternoon.

This is the part of Scry I had the most fun with. You can’t make each town downhill from the previous one. Add the three drops together and everything cancels.

$$
(\varphi_A-\varphi_B)+(\varphi_B-\varphi_C)+(\varphi_C-\varphi_A)=0.
$$

So I keep the traffic counts. Scry identifies states across runs, counts each directed transition and solves a graph Poisson equation. If *B* records the endpoints of each road and *f* the traffic on it, the equation is

$$
BB^\mathsf{T}\varphi=Bf.
$$

That gives me the part of the traffic a difference in elevation can explain. A second solve inside groups of mutually reachable states lets me subtract the local downhill component and keep the circulation. In our little three-town economy all hundred trips on each road survive the subtraction.

Only then do we go looking for somewhere to put the towns on the screen.

There’s a test for this. Shuffle the nodes, reverse the links and runs, jiggle the floor coordinates. On a fixture with 209 states and 369 directed transitions the mesh changed. The largest measured change in the underlying scalar readings was zero. I’m quite fond of a scientific instrument you can pick up and shake.

The Rust library doing this work has one dependency, `serde_json`. Execution traces and Lean proofs become a structure called a `ProofStrand`. GPUI paints the strands and lettering in depth order. The terrain gets its own offscreen wgpu pass on a 64 × 64 grid. You can also leave the graphics card out of the proceedings and ask the library for a small JSON digest.

That’s how Granite got its array.

## Pulling a thread

The third question I asked Granite sounds peculiar until you try it on a change freeze.

A proposed write has all the support it needs. A freeze is in force. In the argument graph the freeze attacks the write, so the write is out. What happens if we discover the record establishing the freeze was false?

The attack goes away. The write comes back.

Now suppose the evidence is stale. We’ve lost the ability to establish whether the freeze is in force. In this simple circuit the write becomes *unknown*. I want a person to look at that. Somebody who tells me the bridge inspection is out of date has given me very different information from somebody who tells me the bridge has reopened.

Scry assigns every node two 64-bit integers, one for yes and one for no. Read vertically down bit position 17 and you’re looking at one experiment on the entire argument. Bit 18 can be the same experiment with a different piece of evidence withdrawn. Neither bit set for a node in a given experiment means unknown. The circuit propagates what it can establish until a pass changes nothing.

That’s 64 little alternate histories in a pair of machine words per node. A node that comes back to life in one of them is something to investigate. Actually granting it authority to write belongs to the runtime.

## How much of the ledger can we throw away?

I built 36 controlled cases, nine apiece for retries, external data reaching a guard, policy deadlocks and revocable evidence blocking a write. Each had one planted problem. Four borrowed event titles and an attack ring from existing examples. The rest were generated. A complete answer had to get all three fields right.

| What the reader got | Mean tokens | Schema decoder | Granite 3.3 2B |
|---|---:|---:|---:|
| Full JSON Lines | 1,989.9 | 36/36 | 0/36 |
| Last 1,024 tokens at most | 1,014.8 | 19/36 | 0/36 |
| Stock compact digest | 110.6 | 36/36 | 0/36 |
| Experimental focused view | 136.9 | 36/36 | 0/36 |

Those token counts cover the view alone. The decoder is code written to read each particular format. I worked on the compact format while looking at these cases, so the 36/36 belongs on the regression bench. It tells me I can still answer these particular questions after throwing away about seventeen out of every eighteen tokens.

There’s a separate trial with longer traces. Five new seeds, 180 single-fault jobs, some as long as 150 events. The same decoder got **178 out of 180**. Both misses were retries. Then I let a second reader list *everything* it could find instead of stopping at the first diagnosis. On 167 jobs it found exactly the planted problem and nothing else. Give it 18 jobs with no planted problem and it raises its hand twice.

You can see why I’d like to keep a distinction between finding a loop and deciding what to do about it.

The last column looks like a printing error. Granite found the right root in 31 of 36 focused views. On the compact views it got every single deadlock’s cycle exactly right. Then it called all nine of them write resurrections. You can be awfully good at pieces of this exam and still flunk it.

I’m keeping the original ledger. Tomorrow I’ll want to ask a question I hadn’t thought of when I designed the digest.

In fact I already have one. In the second specimen, event 18 declined to act on something that came in at event 15. Scry traced it straight back. I went into the recording and took out just the field that said the guard had declined.

The entire trail disappeared from the little report.

*Bench book — Scry revision `2d4ae50`, case 0 in `bench/topographic_assays/receipts/traces.json`. Run `bench/topographic_assays/run --verify` from the checkout to check the published assays against the recorded model replies. The extra cases are in `docs/benchmarks/heldout-assay-1.md` at `33f9076`. The floor test and pressure measurements are in `docs/pressure.md`.*
