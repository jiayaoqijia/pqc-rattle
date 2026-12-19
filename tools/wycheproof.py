"""Converts Wycheproof vectors for ML-KEM, ML-DSA and X25519.

usage: python3 tools/wycheproof.py <folder testvectors_v1 of C2SP/wycheproof> <vectors>

Writes mlkem_wycheproof.txt, mldsa_wycheproof.txt and x25519_wycheproof.txt.
For X25519 it keeps every case. For the other two, of the cases whose comments
differ only in numbers, it keeps the first of each file, and it leaves out
seeds of the wrong length, which our functions can't take.
"""

import json
import os
import re
import sys


def cases(folder, name):
    """The first case of each kind, joined with the fields of its group."""
    with open(os.path.join(folder, name + "_test.json")) as f:
        data = json.load(f)
    seen = set()
    for group in data["testGroups"]:
        for test in group["tests"]:
            words = re.sub(r"\d+", "N", test.get("comment", ""))
            kind = (test["result"], tuple(test.get("flags", [])), words)
            seed = test.get("seed", group.get("privateSeed"))
            right = 128 if "kem" in name else 64
            if kind in seen or (seed is not None and len(seed) != right):
                continue
            seen.add(kind)
            yield {**group, **test, "valid": test["result"] == "valid"}


def write(path, records):
    with open(path, "w") as f:
        f.write("# Converted by tools/wycheproof.py from C2SP/wycheproof.\n\n")
        for record in records:
            for key, value in record.items():
                f.write(f"{key} = {value}\n")
            f.write("\n")


def mlkem(folder):
    for size in (512, 768, 1024):
        for kind in ("", "_encaps", "_keygen_seed", "_semi_expanded_decaps"):
            for t in cases(folder, f"mlkem_{size}{kind}"):
                out = {"op": "", "set": f"ML-KEM-{size}", "tc": t["tcId"]}
                if "seed" in t:
                    out.update(d=t["seed"][:64], z=t["seed"][64:])
                if kind == "_keygen_seed":
                    out.update(op="keygen", ek=t["ek"], dk=t["dk"])
                elif kind == "_encaps":
                    out.update(op="encapsulation", ek=t["ek"], m=t["m"])
                    if t["valid"]:
                        out.update(c=t["c"], k=t["K"])
                else:
                    out.update(op="decapsulation", c=t["c"])
                    if "seed" not in t:
                        out.update(dk=t["dk"])
                    if t["valid"]:
                        out.update(k=t["K"])
                if not t["valid"]:
                    out["op"] += "Refuse"
                yield out


def mldsa(folder):
    for size in (44, 65, 87):
        for kind in ("sign_noseed", "sign_seed", "verify"):
            for t in cases(folder, f"mldsa_{size}_{kind}"):
                out = {"op": "sigver", "set": f"ML-DSA-{size}", "tc": t["tcId"]}
                if "msg" in t:
                    out.update(mode="pure", msg=t["msg"], ctx=t.get("ctx", ""))
                else:
                    out.update(mode="mu", mu=t["mu"])
                if kind == "verify":
                    out.update(pk=t["publicKey"], sig=t["sig"], **{"pass": int(t["valid"])})
                    yield out
                    continue
                out["op"] = "siggen" if t["valid"] else "sigrefuse"
                out["rnd"] = t.get("rnd") or "00" * 32
                if kind == "sign_seed":
                    out.update(seed=t["privateSeed"], pk=t["publicKey"])
                else:
                    out["sk"] = t["privateKey"]
                if t["valid"]:
                    out["sig"] = t["sig"]
                yield out


def x25519(folder):
    with open(os.path.join(folder, "x25519_test.json")) as f:
        data = json.load(f)
    for group in data["testGroups"]:
        for t in group["tests"]:
            yield {"op": "agree", "tc": t["tcId"], "secret": t["private"], "public": t["public"], "shared": t["shared"]}


def main():
    folder, dest = sys.argv[1:3]
    write(os.path.join(dest, "mlkem_wycheproof.txt"), mlkem(folder))
    write(os.path.join(dest, "mldsa_wycheproof.txt"), mldsa(folder))
    write(os.path.join(dest, "x25519_wycheproof.txt"), x25519(folder))


main()
