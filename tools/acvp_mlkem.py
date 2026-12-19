#!/usr/bin/env python3
"""Converts the NIST ACVP ML-KEM internalProjection.json files into the plain
`key = value` vector files that the test binaries read.

usage: acvp_mlkem.py <ACVP json-files folder> <output file>

The JSON files come from gen-val/json-files in
https://github.com/usnistgov/ACVP-Server.
"""
import json
import sys


def load(root, name):
    return json.load(open("%s/%s/internalProjection.json" % (root, name)))


def record(fields):
    return "\n".join("%s = %s" % (k, v) for k, v in fields) + "\n"


def mlkem(root):
    out = []
    for g in load(root, "ML-KEM-keyGen-FIPS203")["testGroups"]:
        for t in g["tests"]:
            out.append(record([("op", "keygen"), ("set", g["parameterSet"]), ("tc", t["tcId"]),
                               ("d", t["d"]), ("z", t["z"]), ("ek", t["ek"]), ("dk", t["dk"])]))
    for g in load(root, "ML-KEM-encapDecap-FIPS203")["testGroups"]:
        f = g["function"]
        for t in g["tests"]:
            head = [("op", f), ("set", g["parameterSet"]), ("tc", t["tcId"])]
            if f == "encapsulation":
                out.append(record(head + [("ek", t["ek"]), ("m", t["m"]), ("c", t["c"]), ("k", t["k"])]))
            elif f == "decapsulation":
                out.append(record(head + [("dk", t["dk"]), ("c", t["c"]), ("k", t["k"])]))
            elif f == "encapsulationKeyCheck":
                out.append(record(head + [("ek", t["ek"]), ("pass", int(t["testPassed"]))]))
            elif f == "decapsulationKeyCheck":
                out.append(record(head + [("dk", t["dk"]), ("pass", int(t["testPassed"]))]))
            else:
                raise SystemExit("unknown function " + f)
    return out


if __name__ == "__main__":
    root, dest = sys.argv[1:3]
    records = mlkem(root)
    with open(dest, "w") as f:
        f.write("# Converted by tools/acvp_to_kat.py from the NIST ACVP-Server vectors.\n\n")
        f.write("\n".join(records))
