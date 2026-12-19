#!/usr/bin/env python3
"""Converts the NIST ACVP ML-DSA internalProjection.json files into the
plain `key = value` vector file that tests/mldsa reads.

usage: acvp_mldsa.py <ACVP json-files folder> <output file>

The JSON files come from gen-val/json-files in
https://github.com/usnistgov/ACVP-Server. To keep the file small, only the
first few cases of each test group are kept. Pre-hash cases are kept only
for the hash functions that this repository implements.
"""
import json
import sys

# The last byte of the hash function's OID, as crates/mldsa uses it.
PH = {"SHA2-256": 1, "SHA2-512": 3, "SHA3-256": 8, "SHA3-512": 10, "SHAKE-128": 11, "SHAKE-256": 12}
PER_GROUP_GEN = 4
PER_GROUP_VER = 8


def load(root, name):
    return json.load(open("%s/%s/internalProjection.json" % (root, name)))


def record(fields):
    return "\n".join("%s = %s" % (k, v) for k, v in fields) + "\n"


def mode(g, t):
    """Returns the fields that say how the message is bound, or None to skip."""
    if g["signatureInterface"] == "internal":
        if g["externalMu"]:
            return [("mode", "mu"), ("mu", t["mu"])]
        return [("mode", "internal"), ("msg", t["message"])]
    if g["preHash"] == "pure":
        return [("mode", "pure"), ("msg", t["message"]), ("ctx", t["context"])]
    if t["hashAlg"] not in PH:
        return None
    return [("mode", "prehash"), ("ph", PH[t["hashAlg"]]), ("msg", t["message"]), ("ctx", t["context"])]


def convert(root):
    out = []
    skipped = 0
    for g in load(root, "ML-DSA-keyGen-FIPS204")["testGroups"]:
        for t in g["tests"]:
            out.append(record([("op", "keygen"), ("set", g["parameterSet"]), ("tc", t["tcId"]),
                               ("seed", t["seed"]), ("pk", t["pk"]), ("sk", t["sk"])]))
    for g in load(root, "ML-DSA-sigGen-FIPS204")["testGroups"]:
        kept = 0
        for t in g["tests"]:
            m = mode(g, t)
            if m is None:
                skipped += 1
                continue
            if kept == PER_GROUP_GEN:
                break
            kept += 1
            rnd = t["rnd"] if not g["deterministic"] else "00" * 32
            out.append(record([("op", "siggen"), ("set", g["parameterSet"]), ("tc", t["tcId"])] + m +
                              [("rnd", rnd), ("sk", t["sk"]), ("sig", t["signature"])]))
    for g in load(root, "ML-DSA-sigVer-FIPS204")["testGroups"]:
        kept = 0
        for t in g["tests"]:
            m = mode(g, t)
            if m is None:
                skipped += 1
                continue
            if kept == PER_GROUP_VER:
                break
            kept += 1
            out.append(record([("op", "sigver"), ("set", g["parameterSet"]), ("tc", t["tcId"])] + m +
                              [("pk", t["pk"]), ("sig", t["signature"]), ("pass", int(t["testPassed"]))]))
    print("skipped %d pre-hash cases whose hash function is not implemented here" % skipped)
    return out


if __name__ == "__main__":
    root, dest = sys.argv[1:3]
    records = convert(root)
    with open(dest, "w") as f:
        f.write("# Converted by tools/acvp_mldsa.py from the NIST ACVP-Server vectors.\n\n")
        f.write("\n".join(records))
