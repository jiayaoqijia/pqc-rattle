#!/usr/bin/env python3
"""Writes vectors/blake2.txt from the official BLAKE2 vectors and hashlib.

usage: blake2_kat.py <blake2-kat.json> <output file>

blake2-kat.json is from testvectors/ in https://github.com/BLAKE2/BLAKE2.
Every BLAKE2b and BLAKE2s case of it is used, with and without a key. Its
messages and keys are the bytes 0, 1, 2, ..., so only their lengths are
written. It has no salt, personalization or short output. Cases for those
come from Python's hashlib, which carries the BLAKE2 reference code.
"""
import hashlib
import json
import random
import sys


def rec(fields):
    return "\n".join("%s = %s" % f for f in fields) + "\n"


def official(path):
    out = []
    for c in json.load(open(path)):
        if c["hash"] not in ("blake2b", "blake2s"):
            continue
        msg, key = bytes.fromhex(c["in"]), bytes.fromhex(c["key"])
        assert msg == bytes(range(len(msg))) and key == bytes(range(len(key)))
        out.append(rec([("op", "kat"), ("alg", c["hash"]), ("klen", len(key)), ("len", len(msg)), ("md", c["out"])]))
    assert len(out) == 1024
    return out


def more():
    rng = random.Random("pqc-rattle blake2")
    out = []
    for alg, f, block in (("blake2b", hashlib.blake2b, 128), ("blake2s", hashlib.blake2s, 64)):
        most, short = block // 2, block // 8
        # Every output length, then every length of key, salt and personalization.
        cases = [(n, 0, 0, 0, 3) for n in range(1, most + 1)]
        cases += [(most, n, 0, 0, 0) for n in range(1, most + 1, 5)]
        cases += [(most, 0, n, 0, 10) for n in range(1, short + 1)]
        cases += [(most, 0, 0, n, 10) for n in range(1, short + 1)]
        # All of them together, around the ends of blocks.
        for n in (0, 1, block - 1, block, block + 1, 2 * block - 1, 2 * block, 2 * block + 1, 1000):
            cases += [(most, 0, 0, short, n), (20, 20, short, short, n),
                      (rng.randint(1, most), rng.randint(1, most), rng.randint(1, short), rng.randint(1, short), n)]
        for outlen, *sizes in cases:
            key, salt, person, msg = (rng.randbytes(n) for n in sizes)
            md = f(msg, digest_size=outlen, key=key, salt=salt, person=person)
            out.append(rec([("op", "hash"), ("alg", alg), ("out", outlen), ("key", key.hex()), ("salt", salt.hex()),
                            ("person", person.hex()), ("msg", msg.hex()), ("md", md.hexdigest())]))
        # Lengths that hashlib refuses.
        for outlen, *sizes in ((0, 0, 0, 0), (most + 1, 0, 0, 0), (most, most + 1, 0, 0), (most, 0, short + 1, 0),
                               (most, 0, 0, short + 1)):
            key, salt, person = (bytes(n) for n in sizes)
            try:
                f(b"", digest_size=outlen, key=key, salt=salt, person=person)
            except ValueError:
                out.append(rec([("op", "refused"), ("alg", alg), ("out", outlen), ("key", key.hex()),
                                ("salt", salt.hex()), ("person", person.hex())]))
            else:
                raise SystemExit("hashlib took a wrong length")
    return out


if __name__ == "__main__":
    src, dest = sys.argv[1:3]
    with open(dest, "w") as f:
        f.write("# Written by tools/blake2_kat.py from the official BLAKE2 vectors and Python's hashlib.\n\n")
        f.write("\n".join(official(src) + more()))
