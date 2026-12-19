"""Makes vectors/hybrid.txt: X25519 with ML-KEM or sntrup761.

usage: python3 tools/hybrid.py <hybrid_openssl> <xwing> <zakura> <vectors> > vectors/hybrid.txt

- <hybrid_openssl> is tools/hybrid_openssl.c, built with OpenSSL 3.5 or later.
  Its program `openssl` has to be on the PATH too.
- <xwing> is a checkout of dconnolly/draft-connolly-cfrg-xwing-kem, whose test
  vectors are copied.
- <zakura> is a checkout of zakura-core/zakura, whose recorded exchanges with
  an independent X25519MLKEM1024 are copied.
- <vectors> is our folder, whose ntruprime.txt has sntrup761 keys.

For SSH it speaks to the machine's own sshd, of OpenSSH 9.9 or later, over a
pipe. We compute the secret here, and the server's signature covers it, so a
signature that verifies shows that the server has the same one.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile

PKCS8 = {"X25519": "302e020100300506032b656e04220420"}


def show(**fields):
    print("".join(f"{k} = {v.hex() if isinstance(v, bytes) else v}\n" for k, v in fields.items()))


def openssl(*args, data=b""):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


# ---- X25519, ML-KEM-768 and sntrup761 for the client ----


def x25519(folder, secret, public=None):
    key = os.path.join(folder, "x.der")
    with open(key, "wb") as f:
        f.write(bytes.fromhex(PKCS8["X25519"]) + secret)
    if public is None:
        return openssl("pkey", "-in", key, "-inform", "DER", "-pubout", "-outform", "DER")[-32:]
    peer = os.path.join(folder, "peer.der")
    with open(peer, "wb") as f:
        f.write(bytes.fromhex("302a300506032b656e032100") + public)
    return openssl("pkeyutl", "-derive", "-inkey", key, "-keyform", "DER", "-peerkey", peer, "-peerform", "DER")


def mlkem(folder, seed, ct=None):
    key = os.path.join(folder, "kem.pem")
    openssl("genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", f"hexseed:{seed.hex()}", "-out", key)
    if ct is None:
        return openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-1184:]
    sealed, secret = os.path.join(folder, "ct"), os.path.join(folder, "ss")
    with open(sealed, "wb") as f:
        f.write(ct)
    openssl("pkeyutl", "-decap", "-inkey", key, "-in", sealed, "-secret", secret)
    with open(secret, "rb") as f:
        return f.read()


P, Q = 761, 4591


def decode(s, m):
    """Decode of the NTRU Prime specification."""
    if len(m) == 1:
        return [(s[0] if m[0] > 1 else 0) + (256 * s[1] if m[0] > 256 else 0)] if m[0] > 1 else [0]
    k, bottom, rest = 0, [], []
    for i in range(0, len(m) - 1, 2):
        product, r, t = m[i] * m[i + 1], 0, 1
        while product >= 16384:
            r, t, k, product = r + s[k] * t, t * 256, k + 1, (product + 255) // 256
        bottom.append((r, t))
        rest.append(product)
    if len(m) % 2:
        rest.append(m[-1])
    high, out = decode(s[k:], rest), []
    for i in range(0, len(m) - 1, 2):
        r, t = bottom[i // 2]
        r += t * high[i // 2]
        out += [r % m[i], (r // m[i]) % m[i + 1]]
    return out + high[len(m) // 2:]


def times(f, g, q):
    """f g in (Z/q)[x] / (x^P - x - 1)."""
    out = [0] * (2 * P - 1)
    for i, a in enumerate(f):
        if a:
            for j, b in enumerate(g):
                out[i + j] += a * b
    for i in range(2 * P - 2, P - 1, -1):
        out[i - P] += out[i]
        out[i - P + 1] += out[i]
    return [x % q for x in out[:P]]


def sntrup(sk, ct):
    """The key in a ciphertext that the server made, so without any check."""
    small = [[(sk[at + i // 4] >> (2 * (i % 4)) & 3) - 1 for i in range(P)] for at in (0, 191)]
    c = [3 * x - (Q - 1) // 2 for x in decode(ct[:1007], [(Q + 2) // 3] * P)]
    e = [3 * x % Q for x in times(small[0], c, Q)]
    e = [(x - Q if x > Q // 2 else x) % 3 for x in e]
    r = [(x + 1) % 3 for x in times(small[1], e, 3)]
    r += [0] * 3
    packed = bytes(sum(r[i + j] << (2 * j) for j in range(4)) for i in range(0, P, 4))
    half = lambda *parts: hashlib.sha512(b"".join(parts)).digest()[:32]
    return half(b"\1", half(b"\3", packed), ct)


# ---- A client of SSH up to the server's signature ----


def string(b):
    return len(b).to_bytes(4, "big") + b


class Reader:
    def __init__(self, data):
        self.data = data

    def string(self):
        n = int.from_bytes(self.data[:4], "big")
        out, self.data = self.data[4:4 + n], self.data[4 + n:]
        assert len(out) == n
        return out


def send(f, payload):
    pad = 8 - (5 + len(payload)) % 8
    pad += 8 if pad < 4 else 0
    f.write((1 + len(payload) + pad).to_bytes(4, "big") + bytes([pad]) + payload + bytes(pad))
    f.flush()


def receive(f):
    n = int.from_bytes(f.read(4), "big")
    body = f.read(n)
    return body[1:n - body[0]]


def ssh(folder, method, share, finish, name):
    """Runs the method with the share. Returns the server's share and the secret."""
    host = os.path.join(folder, "host")
    if not os.path.exists(host):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", host], check=True)
    sshd = subprocess.Popen(["/usr/sbin/sshd", "-i", "-e", "-f", "/dev/null", "-h", host, "-o", f"KexAlgorithms={method}"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    ours = b"SSH-2.0-vectors"
    sshd.stdin.write(ours + b"\r\n")
    sshd.stdin.flush()
    theirs = sshd.stdout.readline().rstrip(b"\r\n")
    lists = [method, "ssh-ed25519"] + ["aes128-ctr"] * 2 + ["hmac-sha2-256"] * 2 + ["none"] * 2 + [""] * 2
    ours_init = b"\x14" + bytes(16) + b"".join(string(x.encode()) for x in lists) + bytes(5)
    send(sshd.stdin, ours_init)
    theirs_init = receive(sshd.stdout)
    send(sshd.stdin, b"\x1e" + string(share))
    reply = receive(sshd.stdout)
    assert theirs_init[0] == 20 and reply[0] == 31
    sshd.kill()
    r = Reader(reply[1:])
    host_key, server, signature = r.string(), r.string(), r.string()
    secret = finish(server)
    digest = getattr(hashlib, name)
    h = digest(b"".join(map(string, [ours, theirs, ours_init, theirs_init, host_key, share, server, secret]))).digest()
    parts, key = Reader(signature), Reader(host_key)
    assert parts.string() == key.string() == b"ssh-ed25519"
    files = [os.path.join(folder, x) for x in ("host.der", "h", "sig")]
    for path, data in zip(files, [bytes.fromhex("302a300506032b6570032100") + key.string(), h, parts.string()]):
        with open(path, "wb") as f:
            f.write(data)
    openssl("pkeyutl", "-verify", "-pubin", "-inkey", files[0], "-keyform", "DER", "-rawin", "-in", files[1], "-sigfile", files[2])
    return server, secret


def ntruprime_keys(folder, count):
    keys, record = [], {}
    with open(os.path.join(folder, "ntruprime.txt")) as f:
        for line in f:
            key, _, value = line.strip().partition(" = ")
            record[key] = value
            if key == "ss" and record["set"] == "sntrup761" and len(keys) < count:
                keys.append((bytes.fromhex(record["pk"]), bytes.fromhex(record["sk"])))
    return keys


def some(label, length):
    return hashlib.shake_256(("hybrid ssh " + label).encode()).digest(length)


def main():
    made, xwing, zakura, vectors = sys.argv[1:5]
    print("# Made by tools/hybrid.py.\n")
    print(subprocess.run([made], capture_output=True, check=True, text=True).stdout, end="")
    with open(os.path.join(zakura, "crates/zakura-quic/src/tls/hybrid/independent_answers.json")) as f:
        recorded = json.load(f)
    # Zakura's side drew only bytes 0x42 for ML-KEM and 0x5a for X25519.
    kem, x = b"\x42" * 32, b"\x5a" * 32
    for name, ours in (("theyDial", {"rand": kem + x}), ("theyListen", {"d": kem, "z": kem, "x_secret": x})):
        r = recorded[name]
        show(op="exchange", set="X25519MLKEM1024", **ours, client=r["dialerShare"], server=r["listenerShare"], secret=r["secret"])
    with tempfile.TemporaryDirectory() as folder:
        for k in range(2):
            seed, x = some(f"seed {k}", 64), some(f"x25519 {k}", 32)
            share = mlkem(folder, seed) + x25519(folder, x)
            finish = lambda s: hashlib.sha256(mlkem(folder, seed, s[:1088]) + x25519(folder, x, s[1088:])).digest()
            server, secret = ssh(folder, "mlkem768x25519-sha256", share, finish, "sha256")
            show(op="exchange", set="mlkem768x25519-sha256", d=seed[:32], z=seed[32:], x_secret=x, client=share, server=server, secret=secret)
        for k, (pk, sk) in enumerate(ntruprime_keys(vectors, 2)):
            x = some(f"x25519 for sntrup761 {k}", 32)
            share = pk + x25519(folder, x)
            finish = lambda s: hashlib.sha512(sntrup(sk, s[:1039]) + x25519(folder, x, s[1039:])).digest()
            server, secret = ssh(folder, "sntrup761x25519-sha512", share, finish, "sha512")
            show(op="exchange", set="sntrup761x25519-sha512", kem_pk=pk, kem_sk=sk, x_secret=x, client=share, server=server, secret=secret)
    with open(os.path.join(xwing, "spec/test-vectors.json")) as f:
        for r in json.load(f):
            show(op="xwing", sk=r["sk"], pk=r["pk"], eseed=r["eseed"], ct=r["ct"], ss=r["ss"])


main()
