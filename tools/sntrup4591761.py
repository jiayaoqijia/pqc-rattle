"""Converts the test data of companyzero/sntrup4591761 (commit 9e0f3af).

usage: python3 tools/sntrup4591761.py <sntrup4591761> [cases] > vectors/sntrup4591761.txt

The data gives the polynomials f, g and r that Sage computed with. Our
functions take random bytes, so this finds bytes that lead to them.
"""

import gzip
import os
import sys

P, W = 761, 286


def small(b):
    return [(b[i // 4] >> (2 * (i % 4)) & 3) - 1 for i in range(P)]


def words(xs):
    return b"".join(x.to_bytes(4, "little") for x in xs).hex()


def uniform(f):
    """The sampler maps a third of the numbers below 2^30 to each of -1, 0, 1."""
    return words([(x + 1) * 0x15555556 for x in f])


def short(f):
    """The sampler sorts the words, whose first 286 get a nonzero value."""
    nonzero = [4 * i + x + 1 for i, x in enumerate(f) if x]
    assert len(nonzero) == W
    return words(nonzero + [4 * i + 1 for i, x in enumerate(f) if not x])


def main():
    cases = int(sys.argv[2]) if len(sys.argv) > 2 else 16
    with gzip.open(os.path.join(sys.argv[1], "testdata", "sage128.gz"), "rt") as f:
        lines = f.read().split()[:cases]
    print("# Converted by tools/sntrup4591761.py from companyzero/sntrup4591761.\n")
    for line in lines:
        f, g, r, pk, sk, ct, ss = line.split(":")
        f, g, r = (small(bytes.fromhex(x)) for x in (f, g, r))
        print(f"set = sntrup4591761\ng_rand = {uniform(g)}\nf_rand = {short(f)}\nr_rand = {short(r)}")
        print(f"pk = {pk}\nsk = {sk}\nct = {ct}\nss = {ss}\n")


main()
