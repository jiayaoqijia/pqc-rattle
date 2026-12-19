#!/usr/bin/env python3
"""Converts Botan's XMSS test-vector files into vectors/xmss.txt.

usage: botan_xmss.py <folder with the .vec files> <output file>

The .vec files are xmss_keygen_reference.vec, xmss_sig.vec,
xmss_verify.vec and xmss_invalid.vec from src/tests/data/pubkey in
https://github.com/randombit/botan. Botan generated them with the XMSS
reference implementation. Botan has no XMSS^MT, so the XMSS^MT records
written here only ask the test to check its own signatures.
"""
import sys

NAMES = ["SHA2_10_256", "SHA2_16_256", "SHA2_20_256", "SHA2_10_512", "SHA2_16_512", "SHA2_20_512",
         "SHAKE_10_256", "SHAKE_16_256", "SHAKE_20_256", "SHAKE_10_512", "SHAKE_16_512", "SHAKE_20_512",
         "SHA2_10_192", "SHA2_16_192", "SHA2_20_192", "SHAKE256_10_256", "SHAKE256_16_256",
         "SHAKE256_20_256", "SHAKE256_10_192", "SHAKE256_16_192", "SHAKE256_20_192"]
OID = dict((name, i + 1) for i, name in enumerate(NAMES))


def records(path):
    out, cur = [], {}
    for line in open(path):
        line = line.rstrip("\n")
        if line.startswith("#"):
            continue
        if not line.strip():
            if cur:
                out.append(cur)
                cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k.strip()] = v.strip()
    if cur:
        out.append(cur)
    return out


def our_sk(botan_sk, n):
    """Botan stores OID || root || PUB_SEED || index || SK_PRF || SK_SEED || derivation.
    Returns None for keys that use Botan's older WOTS+ key derivation."""
    b = bytes.fromhex(botan_sk)
    if len(b) != 4 + 2 * n + 4 + 2 * n + 1 or b[-1] != 2:
        return None
    oid, root, pub_seed = b[:4], b[4:4 + n], b[4 + n:4 + 2 * n]
    idx = b[4 + 2 * n:8 + 2 * n]
    prf, seed = b[8 + 2 * n:8 + 3 * n], b[8 + 3 * n:8 + 4 * n]
    return (oid + idx + seed + prf + root + pub_seed).hex()


def rec(fields):
    return "\n".join("%s = %s" % f for f in fields) + "\n"


def size(name):
    return int(name.rsplit("_", 1)[1]) // 8


def convert(folder):
    out = []
    for r in records(folder + "/xmss_keygen_reference.vec"):
        name = r["Params"].replace("XMSS-", "")
        sk = our_sk(r["PrivateKey"], size(name))
        out.append(rec([("op", "keygen"), ("oid", OID[name]),
                        ("seed", r["SecretSeed"] + r["SecretPrf"] + r["PublicSeed"]),
                        ("pk", r["PublicKey"]), ("sk", sk)]))
    legacy = 0
    for r in records(folder + "/xmss_sig.vec"):
        sk = our_sk(r["PrivateKey"], size(r["Params"]))
        if sk is None:
            legacy += 1
            continue
        out.append(rec([("op", "sign"), ("oid", OID[r["Params"]]), ("sk", sk),
                        ("msg", r["Msg"]), ("sig", r["Signature"])]))
    for r in records(folder + "/xmss_verify.vec"):
        out.append(rec([("op", "verify"), ("oid", OID[r["Params"]]), ("pk", r["PublicKey"]),
                        ("msg", r["Msg"]), ("sig", r["Signature"]), ("pass", 1)]))
    seen = {}
    for r in records(folder + "/xmss_invalid.vec"):
        # All the cases of the first set, and every fourth case of the others.
        at = seen.get(r["Params"], 0)
        seen[r["Params"]] = at + 1
        if r["Params"] != "SHA2_10_256" and at % 4 != 0:
            continue
        out.append(rec([("op", "verify"), ("oid", OID[r["Params"]]), ("pk", r["PublicKey"]),
                        ("msg", r["Msg"]), ("sig", r["InvalidSignature"]), ("pass", 0)]))
    # XMSS^MT sets with subtrees of height 5: one of each hash and size,
    # at 20/4, 40/8 and 60/12.
    for oid, index in ((0x02, 0), (0x02, 37), (0x05, 1023), (0x08, 33), (0x0a, 5), (0x12, 64),
                       (0x1d, 31), (0x22, 32), (0x2a, 1048575), (0x38, 99)):
        out.append(rec([("op", "mt-self"), ("oid", oid), ("index", index)]))
    print("skipped %d signing cases that use Botan's older WOTS+ key derivation" % legacy)
    return out


if __name__ == "__main__":
    folder, dest = sys.argv[1:3]
    with open(dest, "w") as f:
        f.write("# Converted by tools/botan_xmss.py from Botan's XMSS test vectors.\n\n")
        f.write("\n".join(convert(folder)))
