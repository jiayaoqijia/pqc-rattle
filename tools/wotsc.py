#!/usr/bin/env python3
"""Makes vectors/wotsc.txt with the code of Kaspa's WOTS+C pull request.

usage: wotsc.py <rusty-kaspa checkout> <BLAKE3 checkout> <output file>
       wotsc.py <rusty-kaspa checkout> --random <seed> <keys> <output file>

The checkouts are https://github.com/kaspanet/rusty-kaspa at commit 9fed92b,
the head of pull request 1201, and https://github.com/BLAKE3-team/BLAKE3 at
commit 3d2992d (version 1.8.9). Needs cargo, which gets the blake3 crate in
the version that rusty-kaspa uses.

This takes the pull request's verifier and the signer of its benchmark as they
are, and builds them together with wotsc_reference.rs. The first records are
the pull request's own test data, with the changes that its test makes.

The second form writes random cases in the same format, for a larger
comparison: tests/wotsc reads them too.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

MANIFEST = """[package]
name = "wotsc_reference"
version = "0.0.0"
edition = "2024"

[dependencies]
blake3 = "=1.8.3"

[build-dependencies]
blake3 = "=1.8.3"

[workspace]
"""


def reference(checkout, args):
    """Builds the reference and returns what it prints."""
    here = os.path.dirname(os.path.abspath(__file__))
    with tempfile.TemporaryDirectory() as folder:
        for name in ("build.rs", "src/opcodes/wots_c.rs", "src/opcodes/wots_c_params.rs",
                     "benches/support/wots_c.rs"):
            os.makedirs(os.path.dirname("%s/%s" % (folder, name)), exist_ok=True)
            shutil.copy("%s/crypto/txscript/%s" % (checkout, name), "%s/%s" % (folder, name))
        shutil.copy(here + "/wotsc_reference.rs", folder + "/src/main.rs")
        with open(folder + "/Cargo.toml", "w") as f:
            f.write(MANIFEST)
        command = ["cargo", "run", "--release", "--quiet", "--target-dir", folder + "/target", "--"]
        return subprocess.run(command + args, cwd=folder, check=True, stdout=subprocess.PIPE, text=True).stdout


def flip(text, at):
    out = bytearray.fromhex(text)
    out[at] ^= 1
    return out.hex()


def pull_request_cases(checkout):
    """test_wots_c_verification in crypto/txscript/src/lib.rs."""
    data = checkout + "/crypto/txscript/src/opcodes/test-data/wots-c-"
    pk, sig, off_sum = ("".join(open(data + name + ".hex").read().split())
                        for name in ("public-key", "valid", "off-sum"))
    msg = bytes(range(0x20, 0x40)).hex()
    out = ""
    for m, p, s, ok in ((msg, pk, sig, 1), (msg, pk, off_sum, 0), (msg, pk, flip(sig, 32), 0),
                        (flip(msg, 0), pk, sig, 0), (msg, pk, flip(sig, 0), 0), (msg, flip(pk, 0), sig, 0),
                        (msg, pk, flip(sig, -1), 0), (msg, pk, sig[:-2], 0), (msg[:-2], pk, sig, 0),
                        (msg, pk[:-2], sig, 0)):
        out += "op = verify\nmsg = %s\npk = %s\nsig = %s\npass = %d\n\n" % (m, p, s, ok)
    return out


def hash_cases(checkout):
    """The first 32 bytes of each output in test_vectors.json."""
    data = json.load(open(checkout + "/test_vectors/test_vectors.json"))
    out = ""
    for case in data["cases"]:
        out += "op = blake3\nlen = %d\nkey = %s\ncontext = %s\nhash = %s\nkeyed = %s\nderived = %s\n\n" % (
            case["input_len"], data["key"].encode().hex(), data["context_string"].encode().hex(),
            case["hash"][:64], case["keyed_hash"][:64], case["derive_key"][:64])
    return out


def main(args):
    checkout = os.path.abspath(args[0])
    if args[1] == "--random":
        out = "# Random cases made by tools/wotsc.py with the code of Kaspa's pull request.\n\n"
        out += reference(checkout, args[2:4])
    else:
        out = "# Made by tools/wotsc.py from rusty-kaspa pull request 1201 and the BLAKE3 test vectors.\n\n"
        out += hash_cases(args[1]) + pull_request_cases(checkout) + reference(checkout, ["stored"])
    with open(args[-1], "w") as f:
        f.write(out.rstrip("\n") + "\n")
    print("%d records" % out.count("op = "))


if __name__ == "__main__":
    main(sys.argv[1:])
