#!/usr/bin/env python3
"""Converts KEM known-answer files of NIST submissions into a vector file.

usage: nist_kat.py <output file> <cases per set> <set name>=<.rsp file> ...

Keeps the first cases of every .rsp file as they are, and adds the set's
name to each. The tests derive the random input of every case from its
seed, so the files need no other change. Give 0 to keep all cases.

Sources of the .rsp files:
  NTRU Prime, NTRU, HQC: pqc/crypto of https://github.com/bcgit/bc-test-data
  FrodoKEM, eFrodoKEM:   https://github.com/microsoft/PQCrypto-LWEKE
  Kyber:                 Kyber-Round3.zip, from the round 3 submissions on
                         https://csrc.nist.gov/projects/post-quantum-cryptography
"""
import sys


def cases(path):
    cur = {}
    for line in open(path):
        k, sep, v = line.strip().partition(" = ")
        if k == "count" and cur:
            yield cur
            cur = {}
        if sep:
            cur[k] = v
    if cur:
        yield cur


if __name__ == "__main__":
    keep = int(sys.argv[2])
    out = ["# Converted by tools/nist_kat.py from the known-answer files of the NIST submission.\n"]
    for arg in sys.argv[3:]:
        name, _, path = arg.partition("=")
        for n, c in enumerate(cases(path)):
            if keep and n == keep:
                break
            out.append("set = %s\n" % name + "".join(
                "%s = %s\n" % (k, c[k]) for k in ("count", "seed", "pk", "sk", "ct", "ss")))
    open(sys.argv[1], "w").write("\n".join(out))
