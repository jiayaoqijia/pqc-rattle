"""Makes vectors/lamport.txt.

usage: python3 tools/lamport.py > vectors/lamport.txt

The first record is the conformance vector that Appendix A.3 of the format
gives, which this model has to match. The others come from the model alone.
"""

import hashlib
import hmac

VAULT = "SP000000000000000000002Q6VF78.pq-vault"
KEY = "42cc3dbfb86e27820ffb40a7eb597436a0e134a10d5fc8e056e6f8fe5b750ee8"
HASH = "d50b2196f26757c74130241a307f816229f29cbf6423945801f45ef9a2f3cc78"


def sha(b):
    return hashlib.sha256(b).digest()


def mac(key, b):
    return hmac.new(key, b, "sha256").digest()


def make(master, path, digest):
    k = mac(master, path.encode())
    x = [[mac(k, bytes([0x6C, i, b])) for b in (0, 1)] for i in range(256)]
    p = [[sha(v) for v in pair] for pair in x]
    a = bytes(32)
    for pair in p:
        a = sha(a + pair[0] + pair[1])
    bits = [digest[i // 8] >> (7 - i % 8) & 1 for i in range(256)]
    return k, a, b"".join(x[i][b] for i, b in enumerate(bits)) + b"".join(p[i][1 - b] for i, b in enumerate(bits))


def main():
    print("# Made by tools/lamport.py. The first record is the format's own vector.\n")
    for n in range(4):
        master = bytes(range(32)) if n == 0 else sha(b"master %d" % n)
        digest = master if n == 0 else sha(b"digest %d" % n)
        path = f"pq-vault/v1/1/{VAULT}/lamport/0/{n}"
        k, key, sig = make(master, path, digest)
        if n == 0:
            assert key.hex() == KEY and sha(sig).hex() == HASH
        print(f"master = {master.hex()}\npath = {path.encode().hex()}\nk = {k.hex()}")
        print(f"key = {key.hex()}\ndigest = {digest.hex()}\nsig_hash = {sha(sig).hex()}\n")


main()
