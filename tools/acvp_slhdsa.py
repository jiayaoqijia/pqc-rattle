#!/usr/bin/env python3
"""Converts a subset of the NIST ACVP SLH-DSA internalProjection.json files
into the plain `key = value` vector file that the test binary reads.

usage: acvp_slhdsa.py <ACVP json-files folder> <output file>

The JSON files come from gen-val/json-files in
https://github.com/usnistgov/ACVP-Server.

The full set is about 67 MB, mostly signatures, so only a few cases per
parameter set are kept (the ones with the shortest messages):
  keygen  the first two cases
  sign    one deterministic and one randomized, on two interfaces
  verify  one case per interface, one of them an expected failure
Which interface, pre-hash function and failure a set gets rotates, so
that together the sets cover every combination. Pre-hash cases that use
a hash function the Rust code does not have are skipped.
"""
import json
import sys

SETS = ["SLH-DSA-%s-%s" % (h, s)
        for s in ("128s", "128f", "192s", "192f", "256s", "256f")
        for h in ("SHA2", "SHAKE")]

# Pre-hash functions that crates/slhdsa implements.
HASHES = ["SHA2-256", "SHA2-512", "SHA3-256", "SHA3-512", "SHAKE-128", "SHAKE-256"]

IFACES = ["internal", "pure", "prehash"]

# The expected failure that each parameter set gets, in the order of SETS.
REASONS = ["modified message", "modified signature - R", "modified signature - SIGFORS",
           "modified signature - SIGHT", "invalid signature - too small", "modified message",
           "modified signature - R", "modified signature - SIGFORS",
           "modified signature - SIGHT", "invalid signature - too large",
           "modified signature - SIGFORS", "modified signature - SIGHT"]


def load(root, name):
    return json.load(open("%s/%s/internalProjection.json" % (root, name)))


def record(fields):
    return "\n".join("%s = %s" % (k, v) for k, v in fields) + "\n"


def iface(g):
    if g["signatureInterface"] == "internal":
        return "internal"
    return "pure" if g["preHash"] == "pure" else "prehash"


def cases(doc, skipped):
    """Flattens the groups to (group, test, interface), dropping pre-hash
    cases whose hash function is not supported."""
    out = []
    for g in doc["testGroups"]:
        for t in g["tests"]:
            f = iface(g)
            if f == "prehash" and t["hashAlg"] not in HASHES:
                skipped[t["hashAlg"]] = skipped.get(t["hashAlg"], 0) + 1
                continue
            out.append((g, t, f))
    return out


def shortest(found):
    return min(found, key=lambda c: (len(c[1]["message"]), c[1]["tcId"])) if found else None


def keygen_records(doc):
    out = []
    for g in doc["testGroups"]:
        for t in g["tests"][:2]:
            out.append(record([("op", "keygen"), ("set", g["parameterSet"]), ("tc", t["tcId"]),
                               ("skseed", t["skSeed"]), ("skprf", t["skPrf"]),
                               ("pkseed", t["pkSeed"]), ("sk", t["sk"]), ("pk", t["pk"])]))
    return out


def sign_record(c):
    g, t, f = c
    fields = [("op", "sign"), ("set", g["parameterSet"]), ("tc", t["tcId"]), ("iface", f)]
    if f == "prehash":
        fields.append(("hash", t["hashAlg"]))
    fields.append(("sk", t["sk"]))
    if not g["deterministic"]:
        fields.append(("rnd", t["additionalRandomness"]))
    fields.append(("msg", t["message"]))
    if f != "internal":
        fields.append(("ctx", t["context"]))
    fields.append(("sig", t["signature"]))
    return record(fields)


def sign_records(all_cases):
    out = []
    used = 0
    for i, name in enumerate(SETS):
        mine = [c for c in all_cases if c[0]["parameterSet"] == name]
        # Deterministic on one interface, randomized on the next one.
        for f, det in ((IFACES[i % 3], True), (IFACES[(i + 1) % 3], False)):
            found = [c for c in mine if c[2] == f and c[0]["deterministic"] == det]
            if f == "prehash":
                # The pre-hash function rotates too.
                exact = [c for c in found if c[1]["hashAlg"] == HASHES[used % len(HASHES)]]
                used += 1
                found = exact or found
            c = shortest(found)
            if c is None:
                raise SystemExit("no sign case for " + name)
            out.append(sign_record(c))
    return out


def verify_record(c):
    g, t, f = c
    fields = [("op", "verify"), ("set", g["parameterSet"]), ("tc", t["tcId"]), ("iface", f)]
    if f == "prehash":
        fields.append(("hash", t["hashAlg"]))
    fields += [("pk", t["pk"]), ("msg", t["message"])]
    if f != "internal":
        fields.append(("ctx", t["context"]))
    fields += [("sig", t["signature"]), ("pass", int(t["testPassed"])),
               ("why", t["reason"].split(" - ")[-1].replace(" ", "-") if not t["testPassed"]
                else "valid")]
    return record(fields)


def verify_records(all_cases):
    out = []
    for i, name in enumerate(SETS):
        mine = [c for c in all_cases if c[0]["parameterSet"] == name]
        valid = {}
        for f in IFACES:
            valid[f] = shortest([c for c in mine if c[2] == f and c[1]["testPassed"]])
        # One interface gets the failure: the one with no usable valid
        # case if there is such a one, and otherwise they take turns.
        bad = IFACES[(i + 2) % 3]
        for f in IFACES:
            if valid[f] is None:
                bad = f
        for f in IFACES:
            c = valid[f]
            if f == bad:
                found = [c for c in mine if c[2] == f and not c[1]["testPassed"]]
                c = shortest([c for c in found if c[1]["reason"] == REASONS[i]]) or shortest(found)
            if c is None:
                raise SystemExit("not enough verify cases for " + name)
            out.append(verify_record(c))
    return out


def slhdsa(root):
    skipped = {}
    kg = load(root, "SLH-DSA-keyGen-FIPS205")
    out = keygen_records(kg)
    n_keygen = sum(len(g["tests"]) for g in kg["testGroups"])
    sg = cases(load(root, "SLH-DSA-sigGen-FIPS205"), skipped)
    out += sign_records(sg)
    sv = cases(load(root, "SLH-DSA-sigVer-FIPS205"), skipped)
    out += verify_records(sv)
    total = n_keygen + len(sg) + len(sv) + sum(skipped.values())
    print("kept %d of %d cases" % (len(out), total))
    print("skipped %d pre-hash cases with a hash function we do not have:"
          % sum(skipped.values()))
    for h in sorted(skipped):
        print("  %-12s %d" % (h, skipped[h]))
    print("skipped %d usable cases to keep the file small"
          % (total - sum(skipped.values()) - len(out)))
    return out


if __name__ == "__main__":
    root, dest = sys.argv[1:3]
    records = slhdsa(root)
    with open(dest, "w") as f:
        f.write("# Converted by tools/acvp_slhdsa.py from the NIST ACVP-Server vectors.\n\n")
        f.write("\n".join(records))
