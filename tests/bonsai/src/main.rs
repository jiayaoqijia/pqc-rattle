// Known-answer tests for Bonsai against the vectors of its reference
// implementation.

use katfile::Record;
use katfile::Tally;

fn changed(v: &[u8], at: usize) -> Vec<u8> {
    let mut out = v.to_vec();
    out[at] ^= 4;
    out
}

// The signature of a record: either all of it, or that of an earlier record
// with another length and some bytes changed.
fn signature(records: &[Record], r: &Record) -> Vec<u8> {
    if r.has("sig") {
        return r.hex("sig");
    }
    let old = records[r.num("like")].hex("sig");
    let len = r.num("len");
    let at = r.num("at");
    let put = r.hex("put");
    let mut out = Vec::new();
    let mut i = 0;
    while i < len {
        if i >= at && i < at + put.len() {
            out.push(put[i - at]);
        } else if i < old.len() {
            out.push(old[i]);
        } else {
            out.push(0);
        }
        i += 1;
    }
    out
}

// The key pair and the signature have to come out the same from the seeds.
fn sign(t: &mut Tally, i: usize, r: &Record, sig: &[u8], last: &mut (Vec<u8>, Vec<u8>)) {
    let msg = r.hex("msg");
    let ctx = r.hex("ctx");
    let pk = r.hex("pk");
    let mode = r.num("mode") as u8;
    let secret = r.hex("secret");
    let seed = r.hex("seed");
    // A custody key takes seconds to build, so use it again if it is the same.
    if last.0.len() != bonsai::SK_LEN || last.0[0] != mode || !katfile::equal(&last.0[1..41], &secret) {
        let (pk2, sk) = match bonsai::keygen(mode, &secret, &seed) {
            Some(k) => k,
            None => {
                t.check("keygen refused", i, false);
                return;
            }
        };
        t.check("keygen", i, katfile::equal(&pk, &pk2));
        *last = match bonsai::top_leaves(&sk) {
            Some(leaves) => (sk, leaves),
            None => {
                t.check("top leaves refused", i, false);
                return;
            }
        };
    }
    let sk = &last.0;
    let leaves = &last.1;
    t.check("secret key", i, katfile::equal(&sk[41..81], &pk));
    match bonsai::sign_with_leaves(sk, leaves, &msg, &ctx) {
        Some(s) => t.check("sign", i, katfile::equal(&s, sig)),
        None => t.check("sign refused", i, false),
    }
    if mode == bonsai::REGULAR {
        match bonsai::sign(sk, &msg, &ctx) {
            Some(s) => t.check("sign without leaves", i, katfile::equal(&s, sig)),
            None => t.check("sign without leaves refused", i, false),
        }
    }
    // What signing has to refuse.
    let long = vec![0u8; 256];
    t.check("long context", i, bonsai::sign_with_leaves(sk, leaves, &msg, &long).is_none());
    let other = changed(leaves, leaves.len() / 2);
    t.check("other leaves", i, bonsai::sign_with_leaves(sk, &other, &msg, &ctx).is_none());
    t.check("short leaves", i, bonsai::sign_with_leaves(sk, &leaves[1..], &msg, &ctx).is_none());
    t.check("other root", i, bonsai::sign_with_leaves(&changed(sk, 80), leaves, &msg, &ctx).is_none());
    t.check("other mode", i, bonsai::sign_with_leaves(&changed(sk, 0), leaves, &msg, &ctx).is_none());
    t.check("short key", i, bonsai::sign_with_leaves(&sk[..80], leaves, &msg, &ctx).is_none());
    t.check("unknown mode", i, bonsai::keygen(2, &secret, &seed).is_none());
    t.check("short secret", i, bonsai::keygen(mode, &secret[1..], &seed).is_none());
    t.check("short seed", i, bonsai::keygen(mode, &secret, &seed[1..]).is_none());
    // A damaged byte in every part of the signature.
    let mut at = 0;
    while at < sig.len() {
        t.check("damaged", i, !bonsai::verify(&pk, &msg, &ctx, &changed(sig, at)));
        at += 131;
    }
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut last: (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        let sig = signature(&records, r);
        let pk = r.hex("pk");
        let msg = r.hex("msg");
        let ctx = r.hex("ctx");
        t.check("verify", i, bonsai::verify(&pk, &msg, &ctx, &sig) == (r.num("valid") == 1));
        t.check("canonical", i, bonsai::is_canonical(&pk, &msg, &ctx, &sig) == (r.num("canonical") == 1));
        if r.is("op", "sign") {
            sign(&mut t, i, r, &sig, &mut last);
        }
        i += 1;
    }
    t.finish("bonsai");
}
