"""Converts the test data of blueshift-gg/solana-winternitz (commit 9b6b82d).

usage: python3 tools/winternitz.py <solana-winternitz> > vectors/winternitz.txt

Its notes give the seeds: 32 bytes 0x07 for the cases that a verifier has to
accept or refuse, and 32 bytes 0x5a for the signature of a key file.
"""

import json
import os
import sys


def read(name):
    with open(os.path.join(sys.argv[1], "tests", name)) as f:
        return json.load(f)


def show(**fields):
    print("".join(f"{k} = {v}\n" for k, v in fields.items()))


def main():
    print("# Converted by tools/winternitz.py from blueshift-gg/solana-winternitz.\n")
    data = read("vectors.json")
    for case in data["cases"]:
        show(seed="07" * 32, pk=data["public_key"], digest=case["message"], sig=case["signature"], **{"pass": int(case["valid"])})
    data = read("sampled.json")
    digest = b"sampled fixture".ljust(32, b"\0").hex()
    show(seed="5a" * 32, pk=data["public_key"], digest=digest, sig=data["one_time_signature"], **{"pass": 1})


main()
