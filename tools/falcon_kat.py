#!/usr/bin/env python3
"""Converts the Falcon NIST known-answer files into vectors/falcon.txt.

usage: falcon_kat.py <falcon512-KAT.rsp> <falcon1024-KAT.rsp> <output file>

The .rsp files are the ones of the Falcon round 3 submission, as kept in
pqc/crypto/falcon of https://github.com/bcgit/bc-test-data. Only what
verification needs is kept: the public key, the message and the signed
message of every case.
"""
import sys


def cases(path):
    cur = {}
    for line in open(path):
        k, _, v = line.strip().partition(" = ")
        if k == "count" and cur:
            yield cur
            cur = {}
        if v:
            cur[k] = v
    if cur:
        yield cur


if __name__ == "__main__":
    out = ["# Converted by tools/falcon_kat.py from the Falcon round 3 known-answer files.\n"]
    for path in sys.argv[1:3]:
        for c in cases(path):
            out.append("count = %s\nmsg = %s\npk = %s\nsm = %s\n" % (c["count"], c["msg"], c["pk"], c["sm"]))
    open(sys.argv[3], "w").write("\n".join(out))
