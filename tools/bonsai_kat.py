#!/usr/bin/env python3
"""Converts Bonsai's own test vectors into vectors/bonsai.txt.

usage: bonsai_kat.py <kat.json> <output file>

kat.json is from vectors/ in https://github.com/valargroup/bonsai, version
0.4.0. The reference signer made it, and the reference's Rust and Python
verifiers check it. Every case is used. A signature that is mostly the same as
an earlier one is written as that one with some bytes changed.
"""
import json
import sys

MODES = {"regular": 0, "custody": 1}


def change(sig, old):
    """Where `sig` differs from `old`, cut or filled with zeros to the same length, and its bytes there."""
    old = old[:len(sig)].ljust(len(sig), b"\0")
    differ = [i for i in range(len(sig)) if sig[i] != old[i]]
    return (differ[0], sig[differ[0]:differ[-1] + 1]) if differ else (0, b"")


def convert(path):
    data = json.load(open(path))
    assert data["scheme"] == "ZPQ-B2SB-160"
    out, earlier = [], []
    for number, c in enumerate(data["cases"]):
        sig = bytes.fromhex(c["signature"])
        # The reference made this one to break the rule of the smallest counter.
        canonical = c["valid"] and c["name"] != "second-counter-in-layer-0"
        fields = [("name", c["name"]), ("op", "sign" if "secret" in c else "verify")]
        if "secret" in c:
            assert c["valid"]
            fields += [("mode", MODES[c["mode"]]), ("secret", c["secret"]), ("seed", c["pk_seed"])]
        fields += [("pk", c["public_key"]), ("ctx", c["context"]), ("msg", c["message"]), ("valid", int(c["valid"])),
                   ("canonical", int(canonical))]
        changes = [(len(put), like, at, put) for like, old in earlier for at, put in [change(sig, old)]]
        size, like, at, put = min(changes, default=(len(sig), 0, 0, b""))
        if size < len(sig) // 2:
            fields += [("like", like), ("len", len(sig)), ("at", at), ("put", put.hex())]
        else:
            fields += [("sig", sig.hex())]
            earlier.append((number, sig))
        out.append("\n".join("%s = %s" % f for f in fields) + "\n")
    return out


if __name__ == "__main__":
    src, dest = sys.argv[1:3]
    with open(dest, "w") as f:
        f.write("# Converted by tools/bonsai_kat.py from the vectors of Bonsai 0.4.0.\n\n")
        f.write("\n".join(convert(src)))
