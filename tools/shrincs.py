#!/usr/bin/env python3
"""Makes vectors/shrincs.txt with the Python reference of SHRINCS.

usage: shrincs.py <shrincs-bip checkout> <output file>
       shrincs.py <shrincs-bip checkout> --random <seed> <keys> <output file>

The checkout is https://github.com/SHRINCS/shrincs-bip at commit 72c56c1
(version 0.2.0), and every value comes from its impl/shrincs.py. The twelve
cases that it publishes only as fingerprints are made again with its own
tools/gen_test_vectors.py and compared with those fingerprints.

The vectors of https://github.com/SHRINCS/libshrincs (commit e33b4a6) are of
no use here: they are from before H_grind got 8 bytes of padding, not 4.

The second form writes random cases in the same format, for a larger
comparison: tests/shrincs reads them too.
"""
import csv
import importlib.util
import os
import random
import sys
import tempfile
import types


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rec(**fields):
    """A record. Fields that are None are left out."""
    out = ""
    for key, value in fields.items():
        if isinstance(value, (bytes, bytearray)):
            value = value.hex()
        if value is not None:
            out += "%s = %s\n" % (key, value)
    return out


def flip(data, at, bits):
    out = bytearray(data)
    out[at] ^= bits
    return bytes(out)


def official(ref, checkout):
    """The published cases, checked against their fingerprints."""
    sys.modules["impl"] = types.SimpleNamespace(shrincs=ref)
    generator = load(checkout + "/tools/gen_test_vectors.py", "gen_test_vectors")
    out, here = {}, os.getcwd()
    with tempfile.TemporaryDirectory() as folder:
        os.chdir(folder)
        generator.generate_test_vectors()
        for name in ("keygen.csv", "signatures_valid.csv"):
            want = open("%s/vectors/%s.fp" % (checkout, name)).read()
            if open("vectors/%s.fp" % name).read() != want:
                raise SystemExit("%s does not have the published fingerprint" % name)
            out[name] = list(csv.DictReader(open("vectors/" + name)))
        os.chdir(here)
    return out["keygen.csv"], out["signatures_valid.csv"]


def keygen(ref, seed, shape, depth):
    keys = ref.shrincs_keygen(seed, bytes([shape, depth]))
    sk, pk = (None, None) if isinstance(keys, ref.Err) else keys
    return rec(op="keygen", seed=seed, shape=shape, depth=depth, sk=sk, pk=pk), sk, pk


def sign(ref, sk, msg, ctx, counter, rand, damage):
    """`damage` is a list of positions in the signature and bits to flip there."""
    sig = ref.shrincs_sign(msg, ctx, sk, counter, rand)
    fields = dict(op="sign", sk=sk, msg=msg, ctx=ctx, counter=counter, rand=rand)
    if isinstance(sig, ref.Err):
        return rec(**fields), None
    pk = ref.shrincs_pubkey_from_seckey(sk)
    assert ref.shrincs_verify(msg, sig, ctx, pk)
    for bad in [sig + b"\0", sig[:-1]] + [flip(sig, at, bits) for at, bits in damage]:
        assert not ref.shrincs_verify(msg, bad, ctx, pk)
    after = counter
    if counter is not None:
        after = counter + 1 if ref.shrincs_sf_leaf_select(sk[64:66], counter + 1) else None
    bad = b"".join(at.to_bytes(2, "big") + bytes([bits]) for at, bits in damage)
    return rec(**fields, sig=sig, next=after, bad=bad), sig


def verify(ref, pk, msg, ctx, sig, want=None):
    ok = ref.shrincs_verify(msg, sig, ctx, pk)
    assert want is None or ok == want
    return rec(op="verify", pk=pk, msg=msg, ctx=ctx, sig=sig, **{"pass": int(ok)})


def any_leaf(ref, rng, depth, index, msg, ctx, counter="lowest"):
    """A public key and a signature with a leaf at any place. The nodes next to
    its path are made up: a verifier can't tell, as the root follows from them.

    With counter "other" the signature uses another good counter than the
    lowest one. With "bad" the counter gives the wrong sum of digits, and the
    chain values fit those digits, so nothing but the sum is wrong."""
    sk_seed, pk_seed, sl_root, r = (rng.randbytes(16) for _ in range(4))
    height, shape, structure_depth = 255 - depth, rng.randrange(256), rng.randrange(256)
    leaf = (sk_seed, pk_seed, height, index, shape, structure_depth)
    path = rng.randbytes(16 * depth)
    dummy = bytes(32)
    root = ref.fxmss_pubkey_from_sig(index, height, ref.wots_c_sign(dummy, *leaf) + path, dummy, pk_seed)
    bound = bytes([0, len(ctx)]) + ctx + sl_root + msg
    digest = ref.H_msg_sf(r, pk_seed, root, height, index, bound)
    if counter == "lowest":
        sig = ref.wots_c_sign(digest, *leaf)
    else:
        good = counter == "other"
        at = rng.randrange(1000, 60000)
        while (ref.wots_c_map_digest(pk_seed, digest, height, index, at) is not None) != good:
            at += 1
        digits = ref.base_2b(ref.H_grind(pk_seed, ref.WotsCGrind(height, index), digest, at), 4, 32)
        sig = at.to_bytes(2, "big")
        for i in range(32):
            start = ref.PRF(pk_seed, sk_seed, ref.WotsCPrf(height, index, shape, structure_depth, i))
            sig += ref.wots_c_chain_iter(start, 0, digits[i], pk_seed, height, index, i)
    index_len = (min(depth, 32) + 7) // 8
    sig = bytes([height]) + r + index.to_bytes(index_len, "big") + sig + path
    return pk_seed + sl_root + root, sig


def stateful_parts(sig):
    """A byte in the height, R, the index, the counter, the first, a middle and
    the last chain value, and the first and last node of the path."""
    chains = len(sig) - 16 * (255 - sig[0]) - 512
    return [(0, 1), (1, 1), (16, 128), (chains - 3, 1), (chains - 1, 1), (chains, 1),
            (chains + 200, 16), (chains + 511, 128), (chains + 512, 1), (len(sig) - 1, 128)]


# A byte in the first one, R, two FORS secrets and paths, and in the one-time
# signature and the path of some layers.
STATELESS_PARTS = [(0, 1), (1, 1), (16, 128), (17, 1), (40, 2), (2030, 4), (2256, 8), (2257, 16),
                   (2816, 1), (2817, 32), (2960, 64), (3665, 1), (5073, 1), (5632, 2), (5776, 128)]


def stored(ref, checkout):
    rng = random.Random("shrincs")
    keys, signatures = official(ref, checkout)
    out = []
    for r in keys:
        text, sk, pk = keygen(ref, bytes.fromhex(r["seed"]), *bytes.fromhex(r["structure"]))
        assert (sk.hex(), pk.hex()) == (r["seckey"], r["pubkey"])
        out.append(text)
    for r in signatures:
        sig = bytes.fromhex(r["signature"])
        text, again = sign(ref, bytes.fromhex(r["seckey"]), bytes.fromhex(r["message"]), bytes.fromhex(r["ctx"]),
                           int(r["state_ctr"]) if r["state_ctr"] else None,
                           bytes.fromhex(r["opt_rand"]) if r["opt_rand"] else None,
                           STATELESS_PARTS if sig[0] == 255 else stateful_parts(sig))
        assert sig == again
        out.append(text)

    # All the counters of small trees, and the ends of larger ones. The last
    # leaf has no next counter, and one past it there is no stateful signature.
    unbalanced = balanced = None
    for shape, depth, counters in ((0, 1, (0, 1)), (0, 3, (0, 1, 2, 3, 4)), (0, 9, (7, 8, 9)),
                                   (0, 33, (30, 31, 32, 33)), (1, 1, (0, 1)), (1, 2, (0, 1, 2, 3)),
                                   (1, 8, (0, 255)), (1, 9, (256, 511))):
        text, sk, pk = keygen(ref, rng.randbytes(48), shape, depth)
        out.append(text)
        for counter in counters:
            msg, ctx = rng.randbytes(rng.randrange(80)), rng.randbytes(rng.randrange(20))
            size = len(ref.shrincs_sign(msg, ctx, sk, counter, None))
            parts = [(rng.randrange(size), 1 << rng.randrange(8)) for _ in range(6)]
            out.append(sign(ref, sk, msg, ctx, counter, None, parts)[0])
        if (shape, depth) == (0, 3):
            unbalanced = sk, pk
        if (shape, depth) == (1, 2):
            balanced = sk, pk
    sk, pk = unbalanced
    # A counter past the last leaf of the largest tree, which would take too
    # long to make. So the key has another root there, which signing only
    # copies, and the signature verifies under that root.
    deep = sk[:64] + bytes([1, 32]) + sk[66:]
    out.append(sign(ref, deep, b"", b"", 2**32, None, [])[0])
    msg = rng.randbytes(1000)
    out.append(sign(ref, sk, msg, rng.randbytes(255), 0, None, [])[0])
    out.append(sign(ref, sk, msg, rng.randbytes(255), None, rng.randbytes(16), STATELESS_PARTS)[0])

    # What key generation and signing have to refuse.
    for shape, depth in ((0, 0), (1, 0), (1, 33), (1, 255), (2, 3), (255, 255)):
        text, none, _ = keygen(ref, rng.randbytes(48), shape, depth)
        assert none is None
        out.append(text)
        for counter in (0, None):
            text, none = sign(ref, sk[:64] + bytes([shape, depth]) + sk[66:], b"abc", b"", counter, None, [])
            assert none is None
            out.append(text)
    for counter in (0, None):
        text, none = sign(ref, sk, b"abc", bytes(256), counter, None, [])
        assert none is None
        out.append(text)

    # A good signature of each kind with something else wrong. The stateless
    # one is long, so it has fewer cases.
    msg, ctx = b"message", b"context"
    sf_sig = ref.shrincs_sign(msg, ctx, sk, 1, None)
    sl_sig = ref.shrincs_sign(msg, ctx, sk, None, None)
    for case in ((pk, msg, ctx, sf_sig, True), (flip(pk, 0, 1), msg, ctx, sf_sig, False),
                 (flip(pk, 16, 1), msg, ctx, sf_sig, False), (flip(pk, 47, 128), msg, ctx, sf_sig, False),
                 (pk[:47], msg, ctx, sf_sig, False), (pk + b"\0", msg, ctx, sf_sig, False),
                 (b"", msg, ctx, sf_sig, False), (balanced[1], msg, ctx, sf_sig, False),
                 (pk, b"messagf", ctx, sf_sig, False), (pk, b"", ctx, sf_sig, False),
                 (pk, msg, b"", sf_sig, False), (pk, msg, b"contexu", sf_sig, False),
                 (pk, b"tmessage", b"contex", sf_sig, False), (pk, msg, bytes(256), sf_sig, False),
                 (pk, msg, ctx, b"", False), (pk, msg, ctx, sf_sig[:1], False), (pk, msg, ctx, b"\xff", False),
                 (pk, msg, ctx, sf_sig + bytes(16), False), (pk, msg, ctx, sf_sig[:-16], False),
                 (pk, msg, ctx, flip(sf_sig + bytes(16), 0, sf_sig[0] ^ (sf_sig[0] - 1)), False),
                 (pk, msg, ctx, b"\xff" + sf_sig[1:], False),
                 (flip(pk, 47, 128), msg, ctx, sl_sig, False), (pk, b"messagf", ctx, sl_sig, False),
                 (pk, msg, b"contexu", sl_sig, False), (pk, msg, ctx, b"\xfe" + sl_sig[1:], False)):
        out.append(verify(ref, *case))

    # A context of 256 bytes, whose length would be 0 as a single byte. Then
    # this would be the same as the signed message with no context.
    root, rest = pk[16:32], rng.randbytes(240)
    sig = ref.shrincs_sign(rest + root + msg, b"", sk, 2, None)
    out.append(verify(ref, pk, rest + root + msg, b"", sig, True))
    out.append(verify(ref, pk, msg, root + rest, sig, False))

    # Leaves at any depth, with the last index and one past it, if its bytes
    # can hold that.
    for depth in (1, 7, 8, 9, 15, 16, 17, 24, 25, 31, 32, 33, 40, 255):
        last = 2**min(depth, 32) - 1
        out.append(verify(ref, *any_case(ref, rng, depth, last), True))
        if depth % 8 != 0 and depth < 32:
            out.append(verify(ref, *any_case(ref, rng, depth, last + 1), False))
    for counter, ok in (("other", True), ("other", True), ("bad", False), ("bad", False), ("bad", False)):
        out.append(verify(ref, *any_case(ref, rng, 4, 11, counter), ok))
    return out


def any_case(ref, rng, depth, index, counter="lowest"):
    msg, ctx = rng.randbytes(rng.randrange(60)), rng.randbytes(rng.randrange(8))
    pk, sig = any_leaf(ref, rng, depth, index, msg, ctx, counter)
    return pk, msg, ctx, sig


def damaged(rng, sig):
    """A damaged or resized copy of a signature."""
    way = rng.randrange(6)
    if way == 0:
        return sig[:rng.randrange(len(sig))]
    if way == 1:
        return sig + rng.randbytes(rng.randrange(1, 40))
    if way == 2:
        return rng.randbytes(len(sig))
    if way == 3:
        # A height that does not fit the length, or the length that fits it.
        height = rng.randrange(256)
        depth = 255 - height
        size = 5777 if depth == 0 else 531 + (min(depth, 32) + 7) // 8 + 16 * depth
        body = (sig[1:] + rng.randbytes(6000))[:size - 1]
        return bytes([height]) + (body if rng.randrange(2) else sig[1:])
    if way == 4:
        at = rng.randrange(len(sig))
        return sig[:at] + rng.randbytes(len(sig) - at)
    return flip(sig, rng.randrange(len(sig)), rng.randrange(1, 256))


def randoms(ref, seed, keys):
    rng = random.Random("shrincs " + seed)
    out = []
    for number in range(keys):
        if rng.randrange(2):
            shape, depth = 1, rng.choice((1, 2, 3, 4, 5, 6, 7, 8, 10))
        else:
            shape, depth = 0, rng.choice((rng.randrange(1, 20), rng.randrange(1, 256), 255))
        text, sk, pk = keygen(ref, rng.randbytes(48), shape, depth)
        out.append(text)
        last = depth if shape == 0 else 2**depth - 1
        counters = [0, last, rng.randrange(last + 1), rng.randrange(last + 1)]
        if number % 4 == 0:
            counters += [None, rng.choice((last + 1, 2**32, 2**64 - 1))]
        for counter in counters:
            msg = rng.randbytes(rng.choice((0, rng.randrange(100), rng.randrange(5000))))
            ctx = rng.randbytes(rng.choice((0, rng.randrange(256), 255)))
            rand = rng.choice((None, rng.randbytes(16)))
            size = len(ref.shrincs_sign(msg, ctx, sk, 0 if counter is None else min(counter, last), None))
            if counter is None or counter > last:
                size = 5777
            parts = [(rng.randrange(size), rng.randrange(1, 256)) for _ in range(40)]
            text, sig = sign(ref, sk, msg, ctx, counter, rand, parts)
            out.append(text)
            for _ in range(8):
                out.append(verify(ref, pk, msg, ctx, damaged(rng, sig)))
            out.append(verify(ref, flip(pk, rng.randrange(48), 1 << rng.randrange(8)), msg, ctx, sig))
            out.append(verify(ref, pk, flip(msg + b"0", rng.randrange(len(msg) + 1), 1), ctx, sig))
            out.append(verify(ref, pk, msg, rng.randbytes(rng.randrange(300)), sig))
            out.append(verify(ref, rng.randbytes(rng.randrange(100)), msg, ctx, sig))
        for _ in range(10):
            depth = rng.randrange(1, 256)
            index = rng.randrange(2**min(depth, 32))
            if depth % 8 != 0 and depth < 32 and rng.randrange(3) == 0:
                index = rng.randrange(2**depth, 2**((depth + 7) // 8 * 8))
            case = any_case(ref, rng, depth, index, rng.choice(("lowest", "lowest", "other", "bad")))
            out.append(verify(ref, *case))
            out.append(verify(ref, *case[:3], damaged(rng, case[3])))
    return out


def main(args):
    checkout = os.path.abspath(args[0])
    ref = load(checkout + "/impl/shrincs.py", "shrincs")
    if args[1] == "--random":
        head = "# Random cases made by tools/shrincs.py with the SHRINCS reference.\n"
        out = randoms(ref, args[2], int(args[3]))
    else:
        head = "# Made by tools/shrincs.py with the reference of SHRINCS 0.2.0.\n"
        out = stored(ref, checkout)
    with open(args[-1], "w") as f:
        f.write(head + "\n" + "\n".join(out))
    print("%d records" % len(out))


if __name__ == "__main__":
    main(sys.argv[1:])
