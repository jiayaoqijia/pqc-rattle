// Known-answer tests for NTRU against the round 3 test files. The random
// bytes of each case come from its seed, as in NIST's generator.

use katfile::{Record, Tally};
use nistrng::Drbg;
use ntru::Params;

fn params(r: &Record) -> Params {
    if r.is("set", "ntruhps2048509") {
        ntru::HPS2048509
    } else if r.is("set", "ntruhps2048677") {
        ntru::HPS2048677
    } else if r.is("set", "ntruhps4096821") {
        ntru::HPS4096821
    } else if r.is("set", "ntruhps40961229") {
        ntru::HPS40961229
    } else if r.is("set", "ntruhrss701") {
        ntru::HRSS701
    } else if r.is("set", "ntruhrss1373") {
        ntru::HRSS1373
    } else {
        panic!("unknown set")
    }
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        let p = params(r);
        let pk = r.hex("pk");
        let sk = r.hex("sk");
        let ct = r.hex("ct");
        let ss = r.hex("ss");
        let mut rng = Drbg::new(&r.hex("seed"));
        let fg = rng.bytes(p.pair_rand_len());
        let reject = rng.bytes(32);
        match ntru::keygen(&p, &fg, &reject) {
            Some((pk2, sk2)) => {
                t.check("keygen pk", i, katfile::equal(&pk, &pk2));
                t.check("keygen sk", i, katfile::equal(&sk, &sk2));
            }
            None => t.check("keygen refused", i, false),
        }
        let rm = rng.bytes(p.pair_rand_len());
        match ntru::encaps(&p, &pk, &rm) {
            Some((c, k)) => {
                t.check("encaps ct", i, katfile::equal(&c, &ct));
                t.check("encaps ss", i, katfile::equal(&k, &ss));
            }
            None => t.check("encaps refused", i, false),
        }
        match ntru::decaps(&p, &sk, &ct) {
            Some(k) => t.check("decaps ss", i, katfile::equal(&k, &ss)),
            None => t.check("decaps refused", i, false),
        }
        // A damaged ciphertext gives SHA3-256(reject || ct).
        let mut bad = ct;
        let at = (i * 97) % bad.len();
        bad[at] ^= 1 << (i % 8) as u32;
        let mut joined = reject;
        let mut j = 0;
        while j < bad.len() {
            joined.push(bad[j]);
            j += 1;
        }
        match ntru::decaps(&p, &sk, &bad) {
            Some(k) => t.check("damaged ct", i, katfile::equal(&k, &sha3::sha3_256(&joined))),
            None => t.check("damaged ct refused", i, false),
        }
        t.check("short ct", i, ntru::decaps(&p, &sk, &bad[1..]).is_none());
        i += 1;
    }
    t.finish("ntru");
}
