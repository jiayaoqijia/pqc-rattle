"""Makes vectors/lean.txt with the Python references of leanSPHINCS and leanXMSS.

usage: python3 tools/lean.py <lean-sphincs>/evm <lean-xmss>/evm > vectors/lean.txt

Takes some minutes on many cores, since the references are plain Python. Each
record also names bytes of its signature, as offsets of two bytes each. The
references refuse the signature once such a byte is changed, and so must we.
"""

import hashlib
import multiprocessing
import sys

sys.path[:0] = sys.argv[1:3]
import sphincs
import xmss

# Keys and how many messages each signs.
SPHINCS = [(0, 2), (1, 1), (2, 1), (3, 1)]
# First leaf, last leaf, and the leaves that sign.
XMSS = [(0, 0, [0]), (0, 255, [0, 100, 255]), (5, 9, [5, 8]), (1000, 1100, [1023, 1024]), (2**31 - 3, 2**31 + 2, [2**31 - 1, 2**31]),
        (2**32 - 4, 2**32 - 1, [2**32 - 1])]


def some(label, length):
    return hashlib.shake_256(label.encode()).digest(length)


def damage(verify, pk, msg, sig, step):
    spots = list(range(0, len(sig), step)) + [len(sig) - 1]
    for at in spots:
        bad = sig[:at] + bytes([sig[at] ^ 1]) + sig[at + 1:]
        assert not verify(pk, msg, bad)
    return b"".join(at.to_bytes(2, "big") for at in spots)


def record(**fields):
    return "".join(f"{k} = {v.hex() if isinstance(v, bytes) else v}\n" for k, v in fields.items()) + "\n"


def make_sphincs(job):
    k, count = job
    seed = some(f"sphincs seed {k}", 32)
    pk, sk = sphincs.keygen(seed, sphincs.STANDARD)
    out = ""
    for i in range(count):
        msg = some(f"sphincs message {k} {i}", 40)
        sig = sphincs.sign(sk, msg)
        assert sphincs.verify(pk, msg, sig)
        out += record(op="sphincs", seed=seed, pk=pk, msg=msg, sig=sig, bad=damage(sphincs.verify, pk, msg, sig, 613))
    return out


def make_xmss(job):
    first, last, leaves = job
    seed = some(f"xmss seed {first} {last}", 32)
    pk, sk = xmss.keygen_range(seed, first, last)
    out = ""
    for e in leaves:
        msg = some(f"xmss message {e}", 40)
        sig = xmss.sign(sk, e, msg)
        assert xmss.verify(pk, msg, sig)
        out += record(op="xmss", seed=seed, first=first, last=last, leaf=e, pk=pk, msg=msg, sig=sig,
                      bad=damage(xmss.verify, pk, msg, sig, 211))
    return out


if __name__ == "__main__":
    print("# Made by tools/lean.py with the Python references of ethereum/lean-sphincs")
    print("# (commit 8cc0d76) and ethereum/lean-xmss (commit 3b90ffe).\n")
    with multiprocessing.Pool() as pool:
        a = pool.map_async(make_sphincs, SPHINCS, 1)
        b = pool.map_async(make_xmss, XMSS, 1)
        print("".join(a.get() + b.get()), end="")
