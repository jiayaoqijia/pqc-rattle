#!/usr/bin/env python3
"""Converts the NIST ACVP LMS internalProjection.json files into the plain
`key = value` vector file that the lms test binary reads, and adds the RFC
test cases, damaged signatures and round-trip cases. The round-trip cases
carry the key and signature computed by the small reference in this file.

usage: acvp_lms.py <ACVP json-files folder> <output file> [RFC records file]

The JSON files come from gen-val/json-files in
https://github.com/usnistgov/ACVP-Server. The RFC records file defaults to
vectors/lms_rfc.txt, which tools/lms_rfc_vectors.py writes.

The ACVP sigGen files carry no seed, so their signatures cannot be
regenerated; they are used as signatures that must verify.
"""
import hashlib
import json
import os
import sys

# Key generation and signing walk the whole tree, so taller trees are skipped.
MAX_H = 10

FAMILIES = ["SHA256_%s32", "SHA256_%s24", "SHAKE_%s32", "SHAKE_%s24"]
OTS_CODES = {}
LMS_CODES = {}
for f, family in enumerate(FAMILIES):
    for i, w in enumerate([1, 2, 4, 8]):
        OTS_CODES["LMOTS_%s_W%d" % (family % "N", w)] = 1 + 4 * f + i
    for i, h in enumerate([5, 10, 15, 20, 25]):
        LMS_CODES["LMS_%s_H%d" % (family % "M", h)] = 5 + 5 * f + i

tc = 0
counts = {}


def load(root, name):
    return json.load(open("%s/%s/internalProjection.json" % (root, name)))


def record(fields):
    global tc
    tc += 1
    fields = dict(fields)
    key = (fields["op"], fields["src"].split("-case")[0], fields.get("set", ""))
    counts[key] = counts.get(key, 0) + 1
    return "tc = %d\n" % tc + "\n".join("%s = %s" % (k, v) for k, v in fields.items()) + "\n"


def u32(x):
    return "%08X" % x


def height(lms):
    return 5 * ((LMS_CODES[lms] - 5) % 5 + 1)


def codes(g, key):
    """The type codes of a test group, checked against the bytes of a key."""
    lms, ots = LMS_CODES[g["lmsMode"]], OTS_CODES[g["lmOtsMode"]]
    if key[:16] != u32(lms) + u32(ots):
        raise SystemExit("type codes of %s/%s do not match key %s" % (g["lmsMode"], g["lmOtsMode"], key[:16]))
    return lms, ots


def acvp(root):
    out = []
    skipped = 0
    for name in ["LMS-keyGen-1.0"]:
        for g in load(root, name)["testGroups"]:
            for t in g["tests"]:
                lms, ots = codes(g, t["publicKey"])
                if height(g["lmsMode"]) > MAX_H:
                    skipped += 1
                    continue
                out.append(record([("op", "lms_keygen"), ("src", name), ("set", g["lmsMode"] + "/" + g["lmOtsMode"]),
                                   ("lms", lms), ("ots", ots), ("seed", t["seed"]), ("id", t["i"]),
                                   ("pub", t["publicKey"])]))
    print("keyGen: skipped %d cases with tree height over %d (would take minutes)" % (skipped, MAX_H))
    for name in ["LMS-sigVer-1.0", "LMS-sigVer-SP800-208", "LMS-sigGen-1.0", "LMS-sigGen-SP800-208"]:
        for g in load(root, name)["testGroups"]:
            codes(g, g["publicKey"])
            for t in g["tests"]:
                out.append(record([("op", "lms_verify"), ("src", name), ("set", g["lmsMode"] + "/" + g["lmOtsMode"]),
                                   ("acvp_tc", t["tcId"]), ("pub", g["publicKey"]), ("msg", t["message"]),
                                   ("sig", t["signature"]), ("pass", int(t.get("testPassed", True)))]))
    print("sigGen: no seeds in the ACVP files, signatures used as must-verify cases")
    return out


def damaged(op, pub, msg, sig, tag):
    """Malformed keys and signatures made from a good one. All must be
    rejected without the verifier giving up half way."""
    hss = 8 if op == "hss_verify" else 0
    ots = int(sig[hss + 8:hss + 16], 16)
    n = 32 if (ots - 1) // 4 % 2 == 0 else 24
    p = ([265, 133, 67, 34] if n == 32 else [200, 101, 51, 26])[(ots - 1) % 4]
    lms_at = hss + 16 + 2 * n * (p + 1)
    lms = int(sig[lms_at:lms_at + 8], 16)

    def put(s, at, word):
        return s[:at] + word + s[at + 8:]

    sigs = [
        ("empty", ""),
        ("cut-3", sig[:6]),
        ("cut-4", sig[:8]),
        ("cut-7", sig[:14]),
        ("cut-8", sig[:16]),
        ("cut-11", sig[:22]),
        ("cut-12", sig[:24]),
        ("cut-before-lms-type", sig[:lms_at]),
        ("cut-in-lms-type", sig[:lms_at + 6]),
        ("cut-after-lms-type", sig[:lms_at + 8]),
        ("cut-last", sig[:-2]),
        ("extra-byte", sig + "00"),
        ("q-2^h", put(sig, hss, u32(1 << (5 * ((lms - 5) % 5 + 1))))),
        ("q-max", put(sig, hss, "FFFFFFFF")),
        ("ots-type-0", put(sig, hss + 8, u32(0))),
        ("ots-type-17", put(sig, hss + 8, u32(17))),
        ("ots-type-max", put(sig, hss + 8, "FFFFFFFF")),
        ("ots-type-other-w", put(sig, hss + 8, u32(ots + 1 if (ots - 1) % 4 < 3 else ots - 1))),
        ("ots-type-other-n", put(sig, hss + 8, u32((ots - 1 + 4) % 16 + 1))),
        ("lms-type-0", put(sig, lms_at, u32(0))),
        ("lms-type-4", put(sig, lms_at, u32(4))),
        ("lms-type-25", put(sig, lms_at, u32(25))),
        ("lms-type-max", put(sig, lms_at, "FFFFFFFF")),
        ("lms-type-other-h", put(sig, lms_at, u32(lms + 1 if (lms - 5) % 5 < 4 else lms - 1))),
    ]
    pubs = [
        ("pub-empty", ""),
        ("pub-cut-last", pub[:-2]),
        ("pub-extra-byte", pub + "00"),
        ("pub-lms-type-0", put(pub, hss, u32(0))),
        ("pub-lms-type-25", put(pub, hss, u32(25))),
        ("pub-lms-type-other-h", put(pub, hss, u32(lms + 1 if (lms - 5) % 5 < 4 else lms - 1))),
        ("pub-ots-type-0", put(pub, hss + 8, u32(0))),
        ("pub-ots-type-17", put(pub, hss + 8, u32(17))),
        ("pub-ots-type-other-w", put(pub, hss + 8, u32(ots + 1 if (ots - 1) % 4 < 3 else ots - 1))),
    ]
    if hss:
        levels = int(pub[:8], 16)
        sigs += [
            ("nspk-minus-1", put(sig, 0, u32((levels - 2) % 2**32))),
            ("nspk-plus-1", put(sig, 0, u32(levels))),
            ("nspk-8", put(sig, 0, u32(8))),
            ("nspk-max", put(sig, 0, "FFFFFFFF")),
            ("nspk-only", sig[:8]),
        ]
        pubs += [
            ("levels-0", put(pub, 0, u32(0))),
            ("levels-plus-1", put(pub, 0, u32(levels + 1))),
            ("levels-9", put(pub, 0, u32(9))),
            ("levels-max", put(pub, 0, "FFFFFFFF")),
            ("levels-only", pub[:8]),
        ]
    out = []
    for what, s in sigs:
        out.append(record([("op", op), ("src", "damaged"), ("what", tag + "-" + what), ("pub", pub),
                           ("msg", msg), ("sig", s), ("pass", 0)]))
    for what, k in pubs:
        out.append(record([("op", op), ("src", "damaged"), ("what", tag + "-" + what), ("pub", k),
                           ("msg", msg), ("sig", sig), ("pass", 0)]))
    return out


def fixed(label, n):
    """Fixed bytes for the round-trip cases."""
    return hashlib.sha256(label.encode()).hexdigest()[:2 * n].upper()


def reference(lms, ots, seed, ident, q, msg):
    """A plain RFC 8554 key generation and signature (Appendix A keys, the
    randomizer C taken from index 0xfffd), so the round-trip cases also
    compare against a second implementation. Returns (public key, signature).
    """
    f = (ots - 1) // 4
    n = 32 if f % 2 == 0 else 24
    w = 1 << ((ots - 1) % 4)
    p = ([265, 133, 67, 34] if n == 32 else [200, 101, 51, 26])[(ots - 1) % 4]
    ls = ([7, 6, 4, 0] if n == 32 else [8, 6, 4, 0])[(ots - 1) % 4]
    h = 5 * ((lms - 5) % 5 + 1)
    top = (1 << w) - 1

    def H(*parts):
        data = b"".join(parts)
        return hashlib.shake_256(data).digest(n) if f >= 2 else hashlib.sha256(data).digest()[:n]

    def be(x, size):
        return x.to_bytes(size, "big")

    def coef(S, i):
        return (S[i * w // 8] >> (8 - w * (i % (8 // w)) - w)) & top

    def chain(leaf, i, steps):
        x = H(ident, be(leaf, 4), be(i, 2), b"\xff", seed)
        for j in range(steps):
            x = H(ident, be(leaf, 4), be(i, 2), be(j, 1), x)
        return x

    T = [b""] * (2 << h)
    for leaf in range(1 << h):
        K = H(ident, be(leaf, 4), be(0x8080, 2), *[chain(leaf, i, top) for i in range(p)])
        T[(1 << h) + leaf] = H(ident, be((1 << h) + leaf, 4), be(0x8282, 2), K)
    for r in range((1 << h) - 1, 0, -1):
        T[r] = H(ident, be(r, 4), be(0x8383, 2), T[2 * r], T[2 * r + 1])
    C = H(ident, be(q, 4), be(0xfffd, 2), b"\xff", seed)
    Q = H(ident, be(q, 4), be(0x8181, 2), C, msg)
    Q += be((sum(top - coef(Q, i) for i in range(8 * n // w)) << ls) & 0xffff, 2)
    sig = be(q, 4) + be(ots, 4) + C + b"".join(chain(q, i, coef(Q, i)) for i in range(p)) + be(lms, 4)
    r = (1 << h) + q
    while r > 1:
        sig += T[r ^ 1]
        r //= 2
    return be(lms, 4) + be(ots, 4) + ident + T[1], sig


def roundtrips():
    out = []
    # Every LM-OTS set on the smallest tree, and one taller tree per hash.
    cases = []
    for f, family in enumerate(FAMILIES):
        for w in [1, 2, 4, 8]:
            cases.append((family % "M" + "_H5", family % "N" + "_W%d" % w, 7 * f + w))
        cases.append((family % "M" + "_H10", family % "N" + "_W4", 1023 - f))
    for lms, ots, q in cases:
        name = "LMS_%s/LMOTS_%s" % (lms, ots)
        n = 32 if lms.split("_")[1] == "M32" else 24
        seed, ident, msg = fixed("seed " + name, n), fixed("id " + name, 16), fixed("msg " + name, q % 33)
        pub, sig = reference(LMS_CODES["LMS_" + lms], OTS_CODES["LMOTS_" + ots], bytes.fromhex(seed),
                             bytes.fromhex(ident), q, bytes.fromhex(msg))
        out.append(record([("op", "lms_roundtrip"), ("src", "roundtrip"), ("set", name),
                           ("lms", LMS_CODES["LMS_" + lms]), ("ots", OTS_CODES["LMOTS_" + ots]),
                           ("seed", seed), ("id", ident), ("q", q), ("msg", msg),
                           ("pub", pub.hex().upper()), ("sig", sig.hex().upper())]))
    # HSS: (level sets, first state, signatures to make, whether the last one must be refused).
    a = ("SHA256_M32_H5", "SHA256_N32_W4")
    b = ("SHAKE_M24_H5", "SHAKE_N24_W8")
    c = ("SHA256_M24_H5", "SHA256_N24_W2")
    d = ("SHAKE_M32_H5", "SHAKE_N32_W4")
    e = ("SHA256_M32_H10", "SHA256_N32_W4")
    hss = [
        ([a], [30], 3, True),
        ([a, b], [0, 0], 1, False),
        ([d, c], [4, 31], 2, False),
        ([e, c, a], [1022, 31, 30], 5, False),
        ([a, c, d], [31, 31, 30], 3, True),
        ([a, c, d, a, c, d, a, c], [0, 0, 0, 0, 0, 0, 31, 30], 4, False),
        ([c, a, c, a, c, a, c, a], [31, 31, 31, 31, 31, 31, 31, 31], 2, True),
    ]
    for i, (sets, state, count, runs_out) in enumerate(hss):
        name = "hss-%d" % i
        n = 32 if "M32" in sets[0][0] else 24
        fields = [("op", "hss_roundtrip"), ("src", "roundtrip"), ("set", "HSS-L%d" % len(sets)),
                  ("levels", len(sets))]
        for k, (lms, ots) in enumerate(sets):
            fields += [("lms%d" % k, LMS_CODES["LMS_" + lms]), ("ots%d" % k, OTS_CODES["LMOTS_" + ots]),
                       ("q%d" % k, state[k])]
        out.append(record(fields + [("seed", fixed("seed " + name, n)), ("id", fixed("id " + name, 16)),
                                    ("count", count), ("runs_out", int(runs_out)),
                                    ("msg", fixed("msg " + name, 20))]))
    return out


def rfc(path):
    """The records of the RFC file, plus damaged copies of two of them."""
    out = []
    for block in open(path).read().split("\n\n"):
        fields = [l.split(" = ", 1) for l in block.split("\n") if l and not l.startswith("#")]
        if not fields:
            continue
        out.append(record(fields))
        f = dict(fields)
        if f["op"] == "hss_verify" and f["src"] in ("RFC8554-F-case2", "RFC9858-A-case2"):
            out += damaged("hss_verify", f["pub"], f["msg"], f["sig"], f["src"])
    return out


if __name__ == "__main__":
    root, dest = sys.argv[1:3]
    rfc_path = sys.argv[3] if len(sys.argv) > 3 else os.path.join(os.path.dirname(dest) or ".", "lms_rfc.txt")
    records = acvp(root)
    seen = set()
    for g in load(root, "LMS-sigVer-1.0")["testGroups"] + load(root, "LMS-sigVer-SP800-208")["testGroups"]:
        for t in g["tests"]:
            if t["testPassed"] and g["lmsMode"] not in seen:
                seen.add(g["lmsMode"])
                records += damaged("lms_verify", g["publicKey"], t["message"], t["signature"], g["lmsMode"])
    records += rfc(rfc_path)
    records += roundtrips()
    with open(dest, "w") as f:
        f.write("# Converted by tools/acvp_lms.py from the NIST ACVP-Server vectors, with the\n")
        f.write("# RFC 8554 and RFC 9858 test cases from vectors/lms_rfc.txt.\n\n")
        f.write("\n".join(records))
    for key in sorted(counts):
        print("%4d  %s" % (counts[key], "  ".join(k for k in key if k)))
    print("%d records, %d bytes" % (len(records), os.path.getsize(dest)))
