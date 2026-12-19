// Known-answer tests for XMSS against Botan's vectors, and for XMSS^MT against
// vectors from the XMSS reference implementation, which also made Botan's.

use katfile::Tally;

fn copy(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() {
        out.push(v[i]);
        i += 1;
    }
    out
}

// The signature has to verify, but not with a damaged byte in any of its
// parts. Where the subtrees are low, the key pair and the signature also have
// to come out the same from the seed.
fn mt(t: &mut Tally, i: usize, r: &katfile::Record) {
    let oid = r.num("oid") as u32;
    let p = match xmss::xmssmt_params(oid) {
        Some(p) => p,
        None => {
            t.check("mt params", i, false);
            return;
        }
    };
    let pk = r.hex("pk");
    let msg = r.hex("msg");
    let sig = r.hex("sig");
    t.check("mt reference verify", i, xmss::xmssmt_verify(&pk, &msg, &sig));
    let mut at = 0;
    while at < sig.len() {
        let mut bad = copy(&sig);
        bad[at] ^= 4;
        t.check("mt reference damaged", i, !xmss::xmssmt_verify(&pk, &msg, &bad));
        at += sig.len() / 5 + 1;
    }
    if p.tree_height != 5 {
        return;
    }
    let (pk2, mut sk) = match xmss::xmssmt_keygen(oid, &r.hex("seed")) {
        Some(k) => k,
        None => {
            t.check("mt reference keygen refused", i, false);
            return;
        }
    };
    t.check("mt reference keygen", i, katfile::equal(&pk, &pk2));
    // The signature starts with its index.
    let mut k = 0;
    while k < p.index_bytes {
        sk[4 + k] = sig[k];
        k += 1;
    }
    match xmss::xmssmt_sign(&sk, &msg) {
        Some((sig2, _)) => t.check("mt reference sign", i, katfile::equal(&sig, &sig2)),
        None => t.check("mt reference sign refused", i, false),
    }
}

// Signs at `index` under a fixed seed, then checks that the signature
// verifies and that damaged copies do not.
fn mt_self(t: &mut Tally, oid: u32, index: u64) {
    let p = match xmss::xmssmt_params(oid) {
        Some(p) => p,
        None => {
            t.check("mt params", oid as usize, false);
            return;
        }
    };
    let mut seed = vec![0u8; p.seed_len()];
    let mut i = 0;
    while i < seed.len() {
        seed[i] = (i * 5 + (oid as usize) * 17 + 101) as u8;
        i += 1;
    }
    let (pk, mut sk) = match xmss::xmssmt_keygen(oid, &seed) {
        Some(k) => k,
        None => {
            t.check("mt keygen", oid as usize, false);
            return;
        }
    };
    i = 0;
    while i < p.index_bytes {
        sk[4 + i] = (index >> (8 * (p.index_bytes - 1 - i)) as u32) as u8;
        i += 1;
    }
    let msg = [oid as u8, index as u8, 3, 4, 5];
    let (sig, next) = match xmss::xmssmt_sign(&sk, &msg) {
        Some(s) => s,
        None => {
            t.check("mt sign", oid as usize, false);
            return;
        }
    };
    let id = oid as usize;
    t.check("mt sig length", id, sig.len() == p.sig_len());
    t.check("mt verify", id, xmss::xmssmt_verify(&pk, &msg, &sig));
    let mut want = 0u64;
    i = 0;
    while i < p.index_bytes {
        want = (want << 8) | (next[4 + i] as u64);
        i += 1;
    }
    t.check("mt next index", id, want == index + 1);
    let other = [oid as u8, index as u8, 3, 4, 6];
    t.check("mt wrong message", id, !xmss::xmssmt_verify(&pk, &other, &sig));
    // Damage one byte in each part of the signature.
    let mut at = 0;
    while at < sig.len() {
        let mut bad = copy(&sig);
        bad[at] ^= 0x20;
        t.check("mt damaged signature", id, !xmss::xmssmt_verify(&pk, &msg, &bad));
        at += sig.len() / 7 + 1;
    }
    let mut bad = copy(&sig);
    bad[sig.len() - 1] ^= 1;
    t.check("mt damaged last byte", id, !xmss::xmssmt_verify(&pk, &msg, &bad));
    t.check("mt short signature", id, !xmss::xmssmt_verify(&pk, &msg, &sig[..sig.len() - 1]));
    let mut badpk = copy(&pk);
    badpk[3] ^= 0x40;
    t.check("mt wrong oid", id, !xmss::xmssmt_verify(&badpk, &msg, &sig));
    t.check("mt as xmss", id, !xmss::xmss_verify(&pk, &msg, &sig));
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        let oid = r.num("oid") as u32;
        if r.is("op", "keygen") {
            match xmss::xmss_keygen(oid, &r.hex("seed")) {
                Some((pk, sk)) => {
                    t.check("keygen pk", i, katfile::equal(&pk, &r.hex("pk")));
                    t.check("keygen sk", i, katfile::equal(&sk, &r.hex("sk")));
                }
                None => t.check("keygen refused", i, false),
            }
        } else if r.is("op", "sign") {
            let sk = r.hex("sk");
            let msg = r.hex("msg");
            match xmss::xmss_sign(&sk, &msg) {
                Some((sig, next)) => {
                    t.check("sign", i, katfile::equal(&sig, &r.hex("sig")));
                    t.check("sign next", i, next.len() == sk.len() && next[7] == sk[7] + 1);
                }
                None => t.check("sign refused", i, false),
            }
        } else if r.is("op", "verify") {
            let ok = xmss::xmss_verify(&r.hex("pk"), &r.hex("msg"), &r.hex("sig"));
            t.check("verify", i, ok == (r.num("pass") == 1));
        } else if r.is("op", "mt") {
            mt(&mut t, i, r);
        } else if r.is("op", "mt-self") {
            mt_self(&mut t, oid, r.num("index") as u64);
        } else {
            t.check("unknown op", i, false);
        }
        i += 1;
    }
    t.finish("xmss");
}
