# Lab Note 4 — The Ghost in the Changelog

*Can a map of a repository tell you which file you forgot to edit?*

I built a little city out of my codebase. There are districts for crates, lots for files and, if you open up a Rust file, rooms for the functions. You can run time backward and watch the buildings shrink. I even went to the trouble of arranging for the dead ones to keep their plots of land.

Then I entered the city in a contest against a fellow whose entire method of software engineering consists of saying “Have you tried the changelog?”

On Summonr, over forty commits, I beat him by one file.

## The municipal survey

There are two maps in Scry and I use them for different errands.

On the floor I want to know where I left things. Sort the module names, put them in that order along a Hilbert curve and give each a patch of ground. A Hilbert curve folds a line back and forth through a square, so a family of names that sit together in the alphabet tend to wind up in the same neighborhood.

The boundaries come from a weighted Voronoi diagram. An ordinary Voronoi neighborhood gives you the points closer to your well than to anybody else’s. In a power diagram each well gets a weight. At a point *x*, whoever has the smallest value of

$$
\lVert x-p_i\rVert^2-w_i
$$

gets the land. Increasing the weight buys you a bigger estate. Scry adjusts those weights toward target areas based on peak historical lines of code raised to the power 0.82. The sublinear exponent gives the little shops a fighting chance.

Solve the boundaries once for the loaded history and you can scrub through the commits without moving the streets. A deleted module leaves a dark lot. I can find my way back to where the thing used to be.

Press M and the question changes. Now I’m interested in who does business with whom. In the Mapper Cloud two nontrivial eigenvectors of a normalized graph Laplacian supply the horizontal coordinates. Dependency depth, after condensing mutually dependent groups, goes up the vertical axis. The graph takes account of both declared dependencies and changes made together.

The bridges I keep stopping to look at are the dashed ones. Two modules keep turning up on the same day in Git and I can’t find a direct Cargo dependency between them. Scry draws a ghost arch.

There are all sorts of innocent reasons for this. The manual and the thing being documented make a lovely pair. Try getting a Rust compiler to remind you that you’ve forgotten chapter seven.

## The trouble with a map of the past

There’s an absolutely splendid way to cheat at this experiment. Lay out the city using the peak size of every building over its entire life. Now go back to the first commit and ask which of these quaint little cottages is going to become a skyscraper.

For the prediction trial I need a fresh map at the parent of each commit. The benchmark builds a separate file-level graph from what was available then. Its scorer is experimental. The results below belong to that scorer, and you shouldn’t expect the CLI to hand you the same five files.

Take the first 70 percent of first-parent history as a warm-up. After that, look for commits touching 3 to 15 paths. Give each contestant one existing file from the change, chosen deterministically by hashing the parent revision and path. Ask for five companions. Score the answers, then let everybody read the commit. Files that are about to be created count against recall even though nobody can pick them.

My opponent counts the number of earlier commits touching each file. He doesn’t even need to know what the seed file does.

My entry gets a neighborhood bonus of 0.4 for sharing a polygon boundary, up to 0.25 for proximity along the Fiedler vector, and a bonus for changing together without a detected direct import. If *g* is the gap between normalized Fiedler coordinates and *c* the count of those hidden co-changes, the score is

$$
0.4\,\mathbf{1}_{\rm neighbors}+\frac{0.25}{1+10g}+\ln(1+c).
$$

One previous hidden co-change earns about 0.693. The entire geometry department, working overtime, can muster 0.65. You can see where I placed my bets.

## Forty little elections

| Five guesses per commit | Summonr hits | Scry hits |
|---|---:|---:|
| Direct import neighbors | 17 | 8 |
| Geometry alone | 17 | 7 |
| Prior co-change counts | 35 | 15 |
| Most frequently edited files | 39 | 16 |
| Geometry plus hidden co-change | 40 | 10 |

Summonr had 40 eligible trials in the evaluation window. Scry had nine. Counting up the votes one commit at a time produced a surprise. On Summonr the combined scorer won 14 times, tied 11 times and **lost 15 times**. The margin of victory in one particular commit is doing quite a bit of work.

In `e5b74db` I gave it `strand_view.rs`, a file in the Summonr panels UI. Four of the five suggestions turned up in the actual change.

* The model’s `strand.rs` and its matching test had each traveled with the view three times before.
* The model’s `lib.rs` had come along twice.
* The chapter on panels had come along once.

The fifth guess was another view. The fifth actual file was the README. My esteemed colleague from the Department of Churn got zero. Take that one commit out of the tally and the final score flips to 36–39. I picked this example after seeing the scores, so please leave it in the official results.

For a corrective, have a look at `c504134`. The seed was `tests/transmutation_cli.rs`. My map suggested three fixture files, another CLI test and the GitHub bug report template. A clean sweep of five misses. Churn picked up the grammar, the core and, God bless him, the changelog.

## An arch is an invitation to look

There’s a smaller question I still care about. Which files could I miss if I only followed imports?

Of 277 Summonr companions without a detected direct import relationship, the combined scorer found 36 and churn found 33. On Scry it was seven versus six out of sixteen. Our import detector approximates Rust `use` and `mod` relationships. It can miss real connections. Direct neighbors score zero on this subset by definition, an excellent way to win an argument with a compiler if you get to write the rules.

I’d happily keep the arch from the view to the book even if it never wins another contest. It gives me a very specific question to ask during review.

Did anybody tell the people reading chapter seven?

*Bench book — The Git receipts pin Summonr at `30aded7` and Scry at `39d37ed`. The paired counts come from intersecting each method’s five suggestions with the same target set in `history.json`. The file-level assay uses approximate imports and churn-weighted areas. The desktop module map uses Cargo relationships and peak size.*
