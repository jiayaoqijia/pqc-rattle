#!/usr/bin/env python3
"""Pulls the LMS/HSS test cases out of the RFC texts and writes them as
`key = value` records for tools/acvp_lms.py to append to vectors/lms.txt.

usage: lms_rfc_vectors.py <rfc8554.txt> <rfc9858.txt> <output file>

The texts are https://www.rfc-editor.org/rfc/rfc8554.txt (Appendix F) and
https://www.rfc-editor.org/rfc/rfc9858.txt (Appendix A). The output is
checked in as vectors/lms_rfc.txt.
"""
import re
import sys


def hexes(lines):
    """Joins the hex column of the test-case lines, skipping page breaks,
    labels, `# comments` and the `|ascii|` column."""
    out = ""
    for line in lines:
        if "[Page" in line or line.startswith("RFC 8554"):
            continue
        words = line.split("#")[0].split(" |")[0].split()
        if words and re.fullmatch(r"(?:[0-9a-f]{2})+", words[-1]):
            out += words[-1]
    return out


def find(lines, text, start=0):
    for i in range(start, len(lines)):
        if lines[i].strip().startswith(text):
            return i
    raise SystemExit("cannot find '%s'" % text)


def u32(hexstr, at):
    return int(hexstr[2 * at:2 * at + 8], 16)


def record(fields):
    return "\n".join("%s = %s" % (k, v) for k, v in fields) + "\n"


def split_hss(pub, sig):
    """Type codes and leaf numbers of each level of an HSS signature.
    Only needs the lengths, which depend on the type codes alone."""
    n_of = lambda ots: 32 if (ots - 1) // 4 % 2 == 0 else 24
    p_of = lambda ots: ([265, 133, 67, 34] if n_of(ots) == 32 else [200, 101, 51, 26])[(ots - 1) % 4]
    h_of = lambda lms: 5 * ((lms - 5) % 5 + 1)
    levels = u32(pub, 0)
    assert u32(sig, 0) == levels - 1
    out = []
    at = 4
    for _ in range(levels):
        q, ots = u32(sig, at), u32(sig, at + 4)
        n = n_of(ots)
        lms = u32(sig, at + 8 + n * (p_of(ots) + 1))
        out.append((lms, ots, q))
        at += 12 + n * (p_of(ots) + 1) + n * h_of(lms) + 24 + n
    assert at - 24 - n_of(out[-1][1]) == len(sig) // 2
    return out


def rfc8554(path):
    lines = open(path).read().split("\n")
    out = []
    for case in (1, 2):
        a = find(lines, "Test Case %d Public Key" % case)
        b = find(lines, "Test Case %d Message" % case, a)
        c = find(lines, "Test Case %d Signature" % case, b)
        d = find(lines, "Test Case 2 Private Key" if case == 1 else "Acknowledgements", c)
        pub, msg, sig = hexes(lines[a:b]), hexes(lines[b:c]), hexes(lines[c:d])
        src = "RFC8554-F-case%d" % case
        out.append(record([("op", "hss_verify"), ("src", src), ("pub", pub), ("msg", msg),
                           ("sig", sig), ("pass", 1)]))
        if case == 2:
            # Only the second case gives its private key.
            p = find(lines, "Test Case 2 Private Key")
            top = find(lines, "Top level LMS tree", p)
            second = find(lines, "Second level LMS tree", top)
            keys = [hexes(lines[top:second]), hexes(lines[second:a])]
            fields = [("op", "hss_sign_keys"), ("src", src), ("levels", 2)]
            for i, (lms, ots, q) in enumerate(split_hss(pub, sig)):
                assert len(keys[i]) == 96
                fields += [("lms%d" % i, lms), ("ots%d" % i, ots), ("seed%d" % i, keys[i][:64]),
                           ("id%d" % i, keys[i][64:]), ("q%d" % i, q)]
            out.append(record(fields + [("msg", msg), ("sig", sig), ("pub", pub)]))
    return out


def rfc9858(path, max_h):
    lines = open(path).read().split("\n")
    out = []
    starts = [i for i, l in enumerate(lines) if re.match(r"A\.\d\.  Test", l)]
    starts.append(find(lines, "Acknowledgements", starts[-1]))
    for case in range(4):
        sec = lines[starts[case]:starts[case + 1]]
        caps = [i for i, l in enumerate(sec) if l.strip().startswith("Figure")]
        assert len(caps) == 4
        priv, pub, msg, sig = [hexes(sec[a + 1:b]) for a, b in zip([0] + caps[:-1], caps)]
        src = "RFC9858-A-case%d" % (case + 1)
        out.append(record([("op", "hss_verify"), ("src", src), ("pub", pub), ("msg", msg),
                           ("sig", sig), ("pass", 1)]))
        (lms, ots, q), = split_hss(pub, sig)
        h = 5 * ((lms - 5) % 5 + 1)
        if h > max_h:
            print("%s: skipped keygen and signing, tree height %d takes minutes" % (src, h))
            continue
        seed, ident = priv[:-32], priv[-32:]
        out.append(record([("op", "lms_keygen"), ("src", src), ("lms", lms), ("ots", ots),
                           ("seed", seed), ("id", ident), ("pub", pub[8:])]))
        out.append(record([("op", "lms_sign"), ("src", src), ("lms", lms), ("ots", ots),
                           ("seed", seed), ("id", ident), ("q", q), ("msg", msg), ("sig", sig[8:])]))
    return out


if __name__ == "__main__":
    a, b, dest = sys.argv[1:4]
    records = rfc8554(a) + rfc9858(b, 10)
    with open(dest, "w") as f:
        f.write("# Test cases of RFC 8554 Appendix F and RFC 9858 Appendix A,\n")
        f.write("# extracted by tools/lms_rfc_vectors.py.\n\n")
        f.write("\n".join(records))
    print("%d records" % len(records))
