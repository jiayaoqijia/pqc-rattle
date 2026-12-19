---
name: pqc-rattle-dev
description: Work on the pqc-rattle repository itself - port or add a post-quantum scheme in the Rattle dialect of Rust, convert test vectors, run all tests, prove the programs with Rattle and Bazel, and prepare a pull request. Use it when changing code in crates/, tests/, vectors/ or tools/ of pqc-rattle, or when proving a program that uses its crates.
---

# Working on pqc-rattle

`CONTRIBUTING.md` has the rules. This page is the order of work, and what the
rules leave you to find out.

## Adding or porting a scheme

1. **Find the specification and the official answers first.** Note the version
   and the commit: drafts change without a new name. Without independent vectors,
   run the reference code to make some, and keep that program in `tools/`.
2. **Check the licence of any code that you follow.** CC0, MIT, ISC, BSD and
   Apache 2.0 are fine. Name it at the top of the file, in `Cargo.toml` and in
   `THIRD_PARTY.md`.
3. **Write `crates/NAME/src/lib.rs`** with plain `while` loops, arrays, slices and
   `Vec`. Copy `Cargo.toml` and `BUILD.bazel` from a crate like it. Use `sha2`,
   `sha3`, `blake2`, `blake3`, `aes` and `sort` instead of new ones.
4. **Write `tests/NAME`**, which reads `vectors/NAME.txt` and ends with
   `NAME: N passed, M failed`. Count damaged input that has to be refused as
   checks too, each with one thing wrong.
5. **Add it** to `tools/test.sh`, `tests/hostile`, the tour in
   `skills/pqc-rattle/references/tour.rs`, the README's tables with the number of
   checks, `vectors/README.md`, and `tools/upstream.txt`.
6. **Compare with the reference on random input** at least once, with thousands
   of cases, and write down what you ran.

## Style that both compilers take

- No iterator chains, traits, generics, macros of your own, `u128` or `unsafe`.
- Overflow stops the program, also in release builds. Use `wrapping_add` and the
  like where wrapping is meant.
- Return `Option` or `bool` for bad input. No input may cause a panic, so check
  every length before indexing.
- No branch, index or division may depend on a secret. If the format forces one,
  say so in a comment and in the README's section on timing.
- Write constants as plain literals or structs. Rattle refuses a constant that
  calls a `const fn` of another crate.
- Let the caller pass in all randomness.

## Testing

```sh
tools/test.sh                                            # everything, a few minutes
cargo run --release -p mlkem-kat -- vectors/mlkem.txt    # one scheme
tools/test.sh 200                                        # more damaged input
```

A run is good if each line ends in `0 failed`, `0 accepted` or `0 panics`. The
XMSS tests take most of the time.

## Proving

This needs x86-64 Linux, Bazel 9.3.1, and Rattle beside the repository at the
commit that the README names. Building Rattle's compiler takes hours, so look
for one that exists before you start.

```sh
bazel build //crates/... //tests/...
bazel-bin/tests/mlkem/mlkem_kat vectors/mlkem.txt
```

- Only Bazel's exit status counts. With 0, every proof was accepted.
- `NAME.verdict` is the program that was proved. A file `NAME.verdict.axioms`
  would list axioms, and there should be none.
- Memory safety needs no proof by hand in this style. If Rattle leaves a goal
  open, first make the code simpler: check the length before the loop, or index
  in place of slicing.
- Never get a pass with `proved = False`, `unproved`, an axiom or `unsafe`.
- The proof says nothing about right results, panics or timing. Don't claim more.

To prove a program of your own, add a `rattle_binary` like the one in
`tests/mlkem/BUILD.bazel`, with the crates that it uses as `deps`.

## Before a pull request

- [ ] `tools/test.sh` passes, and you say on which system
- [ ] `bazel build //crates/... //tests/...` passes, or you say that you couldn't run it
- [ ] The README's counts match what the tests print, and so does the total
- [ ] `THIRD_PARTY.md` and `vectors/README.md` name every new source
- [ ] The commit's subject starts with the part that it changes, as in `mlkem: ...`
