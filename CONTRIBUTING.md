# Contributing

Bug reports, fixes, new schemes and proofs are all welcome. For a security
problem, see [SECURITY.md](SECURITY.md) instead of opening an issue.

## Setting up

Stable Rust is enough for most work:

```sh
git clone https://github.com/jiayaoqijia/pqc-rattle
cd pqc-rattle
tools/test.sh
```

It builds every crate and runs all known-answer tests, then calls every
scheme with damaged input. Building with Rattle needs x86-64 Linux; the
[README](README.md#building-with-rattle) says how.

There is no CI, so please run `tools/test.sh` before you open a pull request,
and say in it what you ran. If you can, also run
`bazel build //crates/... //tests/...`. If you can't, say so, and a
maintainer will.

## Code

The sources have to build with both rustc and Rattle, so they use little of
the language:

- Plain `while` loops, arrays, slices and `Vec`. No iterator chains, traits,
  generics, macros of our own, `u128` or `unsafe`.
- Arithmetic that is meant to wrap says so, as in `wrapping_add`. Everything
  else must not overflow, and release builds here check that.
- Functions return `Option` or `bool` for bad input. They never panic,
  whatever bytes a caller passes as a key, ciphertext or signature.
- No branch, index or division depends on a secret, unless the format of the
  scheme forces it. Then a comment says so, and the README lists it.
- The caller supplies all randomness.
- The top of each file names the specification, and any reference
  implementation that it follows, with its licence.

The program in `tests/hostile` is for rustc only, so these rules don't apply
to it.

## Adding a scheme

1. Put it in `crates/NAME`, with a `Cargo.toml` and a `BUILD.bazel` like the
   others have.
2. Find official known-answer vectors, add a script to `tools/` that converts
   them, and put the result in `vectors/NAME.txt`. Vectors that the new code
   made itself prove little. If there are no others, say so in
   [vectors/README.md](vectors/README.md).
3. Add a test in `tests/NAME`, and the scheme to `tests/hostile`,
   `tools/test.sh` and the examples in `skills/pqc-rattle/references/tour.rs`.
4. Add a row to the README's tables of schemes, with the number of checks that
   the test prints, and change the total at the top. If a product uses the
   scheme, add that too, with a source.
5. List what you followed, and where the vectors came from, in
   [THIRD_PARTY.md](THIRD_PARTY.md).

## Following upstream

Many schemes here are drafts that still change. `tools/upstream.txt` lists the
projects and documents that each crate follows, with the version that we have
looked at, and this reports what has changed since:

```sh
python3 -I tools/upstream.py
```

A new scheme needs a line there too. Change a line only together with the code
that follows the new version, or with the reason why nothing has to change.

## Commits and pull requests

- Start a commit's subject with the part that it changes, such as
  `mlkem: refuse keys of the wrong length`.
- One change per pull request, against `main`.
- A bug fix comes with a test that fails without it.

By contributing, you agree that your work is under the
[GNU General Public License, version 3](LICENSE), like the rest. Only
follow code whose licence allows that: CC0, MIT, ISC, BSD and Apache 2.0 do.
