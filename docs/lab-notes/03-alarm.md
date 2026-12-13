# Lab Note 3 — The Alarm That Was Two Steps Too Early

*My best-looking result survived exactly as long as it took to change the random seed.*

I had a lovely number for the newsletter. Zero.

I’d built an alarm that watched a job work its way across Scry’s terrain. On the first trial it caught nine of the ten jobs headed for a human Hold and interrupted zero of the ten jobs that would have finished successfully.

I was especially taken with the zero. It seemed a shame to leave it alone with only ten examples for company, so I made it some friends.

Thirty fresh batches later I had interrupted 32 perfectly good jobs.

## What’s in a hill?

Say a hundred jobs pass through a particular state. Ninety eventually finish, five end up on Hold and five get quarantined. Elsewhere on the map there’s a state where the same three outcomes split roughly evenly.

I’d like to see that second neighborhood from a long way off. Scry raises the floor there using the entropy of the eventual outcomes. For each state, count a visiting run once, even if it wandered through thirty times. Divide the three counts by their sum to get probabilities and compute

$$
H=-\sum_{i:p_i>0}p_i\log_3 p_i.
$$

The first neighborhood scores about 0.36. The second is close to 1. A place where absolutely everybody ends in disaster gets a beautifully serene zero. Entropy measures how much doubt remains about the ending. You’ll want to know which ending before you buy property down there.

I mark a road if I’ve seen it in training and its ends straddle 0.55. Crossing counts in either direction. The experimental alarm waits for a loop score above 0.75 on the crossing step or one of the following three steps.

This is a replay experiment. The harness takes the maximum loop score on the part of the trace visible so far. The live `scry watch` command has its own rules. And although Scry computes elevation and circulation on the same graph, neither goes into this alarm.

## Where I hid the answers

The generator gives each imaginary job a destination before it sets off. Success, Hold or Quarantine. It gives the job 8 to 15 shared intake steps, then picks a route called build, review or inspect. A Hold-bound job takes review 80 percent of the time. A successful job takes it 10 percent of the time.

Then there’s a little three-way policy squabble I can drop into the route. The chances are 92 percent for Hold, 16 percent for success and 28 percent for Quarantine, space permitting. That triangle gets a fixed score of 0.94. If you read the first lab note, this is where those decimal places come back to haunt me.

I have practically hung a bell around the neck of the thing I’m hunting. The question is how well the alarm can hear a bell under unusually favorable laboratory conditions.

I repeated the original 70 training runs and 30 held-out replays with each seed from 904 through 933. Each batch got a fresh map made from its own training runs. That gives us 900 held-out jobs, 300 of each kind. No peeking at the ending during replay. The alarm has to fire before the last step.

| Rule | Holds caught | Good jobs stopped | Quarantines caught | Steps saved per Hold |
|---|---:|---:|---:|---:|
| 30 steps or 150 mana | 300 | 203 | 0 | 11.35 |
| Entropy crossing | 225 | 214 | 99 | 20.49 |
| Loop alone | 273 | 47 | 67 | 23.91 |
| Crossing followed by loop | 203 | 32 | 23 | 17.38 |
| Review route with its opening attack ring | 215 | 9 | 5 | 18.57 |

The last row is a deliberately nosy control. I know how I wrote the generator. I can look for the word *review* at the branch and check whether its first three events form the planted ring as soon as the third arrives. This is an embarrassingly cheap way to beat my elaborate alarm on both Hold catches and false stops. It does considerably worse on Quarantine.

Savings count the steps remaining at the first alarm, with a zero for every miss. They assume stopping costs nothing. I haven’t deducted the cost of making a human come downstairs to find out why the printer is beeping again.

If I add the crossing requirement to the loop alarm, I spare 15 good jobs and miss 70 extra Holds. I’d like a price for each of those events before I put anybody’s hand on the big red switch.

## Move the argument two chairs down

There’s a suspiciously convenient detail about the original fixture. The three participants in the dispute sit in the first three chairs after intake. The alarm permits a lag of up to three steps. I wondered how much of the apparatus I’d accidentally built around the seating plan.

I moved all three attack links two events later, leaving the recorded states, mana bills, outcomes and job lengths alone. If the new triangle wouldn’t fit, I left it out. Every Hold run had room. I kept the training maps frozen.

Take seed 904, job 76. It’s 37 steps long. There’s a crossing at 14. The old ring closes at 16. The new one closes at 18. The loop detector sees both. The combined alarm goes from saving 21 steps to sitting there quietly until the job ends.

| Timing of the dispute | Allowed lag | Holds caught / 300 | Good jobs stopped / 300 |
|---|---:|---:|---:|
| Original | 3 | 203 | 32 |
| Two steps later | 3 | 57 | 11 |
| Original | 5 | 203 | 32 |
| Two steps later | 5 | 203 | 32 |

The loop-only detector caught 273 Holds in both versions. The damage happened in the little word *within*.

I tried five steps **after** seeing the damage. That last row is an explanation of the failure on these fixtures. I’ve spent my chance to use the same jobs as an honest test of the new setting.

What I want next is a week’s worth of ordinary jobs where the alarm has its wires disconnected from the stop button. Write down when it would have fired. Let the jobs finish. Keep the boring successes, especially the ones that recover from a perfectly real argument.

I’ve had quite enough excitement out of ten of them.

*Bench book — The first trial is seed 903 in the pinned phase assay. The additional runs use `alarm.py`. Each row of `alarm.csv` gives the first alarm step under each rule, with a blank for silence. The 900 replays share 30 fitted maps. These numbers describe a synthetic generator.*
