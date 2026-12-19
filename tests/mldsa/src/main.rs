// Known-answer tests for ML-DSA against the vectors of NIST ACVP and Wycheproof.

use katfile::Record;
use katfile::Tally;

fn to32(v: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = v[i];
        i += 1;
    }
    out
}

fn to64(v: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        out[i] = v[i];
        i += 1;
    }
    out
}

fn sign(p: &mldsa::Params, r: &Record) -> Option<Vec<u8>> {
    let sk = if r.has("seed") { mldsa::keygen(p, &to32(&r.hex("seed"))).1 } else { r.hex("sk") };
    let rnd = to32(&r.hex("rnd"));
    if r.is("mode", "mu") {
        mldsa::sign_mu(p, &sk, &to64(&r.hex("mu")), &rnd)
    } else if r.is("mode", "internal") {
        let msg = r.hex("msg");
        let parts: [&[u8]; 1] = [&msg];
        mldsa::sign_internal(p, &sk, &parts, &rnd)
    } else if r.is("mode", "pure") {
        mldsa::sign(p, &sk, &r.hex("msg"), &r.hex("ctx"), &rnd)
    } else {
        mldsa::sign_prehash(p, &sk, &r.hex("msg"), &r.hex("ctx"), r.num("ph") as u8, &rnd)
    }
}

fn verify(p: &mldsa::Params, r: &Record) -> bool {
    let pk = r.hex("pk");
    let sig = r.hex("sig");
    if r.is("mode", "mu") {
        mldsa::verify_mu(p, &pk, &to64(&r.hex("mu")), &sig)
    } else if r.is("mode", "internal") {
        let msg = r.hex("msg");
        let parts: [&[u8]; 1] = [&msg];
        mldsa::verify_internal(p, &pk, &parts, &sig)
    } else if r.is("mode", "pure") {
        mldsa::verify(p, &pk, &r.hex("msg"), &r.hex("ctx"), &sig)
    } else {
        mldsa::verify_prehash(p, &pk, &r.hex("msg"), &r.hex("ctx"), r.num("ph") as u8, &sig)
    }
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        let tc = r.num("tc");
        let p = if r.is("set", "ML-DSA-44") {
            mldsa::MLDSA44
        } else if r.is("set", "ML-DSA-65") {
            mldsa::MLDSA65
        } else {
            mldsa::MLDSA87
        };
        if r.is("op", "keygen") {
            let (pk, sk) = mldsa::keygen(&p, &to32(&r.hex("seed")));
            t.check("keygen pk", tc, katfile::equal(&pk, &r.hex("pk")));
            t.check("keygen sk", tc, katfile::equal(&sk, &r.hex("sk")));
        } else if r.is("op", "siggen") {
            if r.has("seed") {
                let (pk, _) = mldsa::keygen(&p, &to32(&r.hex("seed")));
                t.check("siggen pk", tc, katfile::equal(&pk, &r.hex("pk")));
            }
            match sign(&p, r) {
                Some(sig) => t.check("siggen", tc, katfile::equal(&sig, &r.hex("sig"))),
                None => t.check("siggen refused", tc, false),
            }
        } else if r.is("op", "sigrefuse") {
            t.check("sigrefuse", tc, sign(&p, r).is_none());
        } else if r.is("op", "sigver") {
            t.check("sigver", tc, verify(&p, r) == (r.num("pass") == 1));
        } else {
            t.check("unknown op", tc, false);
        }
        i += 1;
    }
    t.finish("mldsa");
}
