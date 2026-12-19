# What the proofs show

Rattle checks a proof about every program that it builds. This page says what
the proofs here claim, what they rest on, and what they leave open. Rattle's
own [threat model](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md)
has the details, and this page is only a summary of the parts that matter here.

## What is proved

For each of the 22 programs in `tests/` that Rattle builds: **whatever the
input, the program has no undefined behaviour.** It doesn't read or write out of
bounds, use freed memory or uninitialised values, or race between threads.

- The proof covers the program with every crate below it: the scheme, its hash
  functions, the test's own code and Rattle's standard library.
- It reaches down to the x86-64 executable, through Rattle's verified backend.
- No crate here sets `proved = False`, lists modules as `unproved`, adds an
  axiom, or calls foreign code.
- No source file in `crates/` uses `unsafe`.

The programs are the known-answer tests. A program of yours that uses these
crates needs its own build, and gets its own proof.

## What is not proved

| Question | What we have instead |
|---|---|
| Are the results right? | Known-answer tests, and comparisons with other implementations. Nobody has written contracts yet |
| Can it panic? A panic is defined behaviour | 55,000 calls with damaged input |
| Does it always end? | Nothing. The loops that search, as in signing, could in theory go on |
| Does it run in constant time? | One look at the compiled code with Valgrind. `cargo` builds of seven schemes failed it. See [Timing](README.md#timing) |
| Are secrets wiped? | They are not |
| Can it run out of memory or stack? | Nothing. Either one stops the program, and the theorem allows that |

So the proofs rule out one class of bugs, the one behind most memory
corruption. They would not notice a scheme that computes the wrong thing.

## With stable Rust

None of this covers what `cargo` builds. There you rely on rustc, and on safe
Rust. The same sources pass the same tests there, but no proof comes with the
result.

## What the proofs rest on

- **AnTT**, the proof assistant that checks the proofs. It is new, and no person
  has read its kernel line by line.
- **Rattle's front end**, which turns source code into the form that the
  proofs are about. It is not proved correct, and is known to compile some
  programs wrongly. Such a program still gets its proof, but of something
  other than what the source says. Our tests run the compiled programs, so they
  would show it if the results changed.
- **The definitions**: the meaning of that form, the logic, and the contracts of
  the standard library.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle models them.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale
  proof caches, and expect to find more.
- We prove with commit 3237c1496 only, on one kind of machine.
- We built in folders that kept Bazel's caches from earlier builds, so we rely
  on Bazel to notice every change.

## Check it yourself

[Building with Rattle](README.md#building-with-rattle) has the steps. Trust
Bazel's exit status: `bazel build //crates/... //tests/...` ends with 0 only if
every proof was accepted. `NAME.verdict` is then the program that was verified,
and `NAME` a copy of it. If any axioms were used, Rattle prints them and writes
them to `NAME.verdict.axioms`. There should be none.
