// Known-answer tests for NTRU Prime against the round 3 test files, and for
// sntrup4591761 against the values that its Go port got from Sage. The random
// bytes of each round 3 case come from its seed, as in NIST's generator.

use katfile::{Record, Tally};
use nistrng::Drbg;
use ntruprime::{sntrup4591761, Params};

fn params(r: &Record) -> Params {
    if r.is("set", "sntrup653") {
        ntruprime::SNTRUP653
    } else if r.is("set", "sntrup761") {
        ntruprime::SNTRUP761
    } else if r.is("set", "sntrup857") {
        ntruprime::SNTRUP857
    } else if r.is("set", "sntrup953") {
        ntruprime::SNTRUP953
    } else if r.is("set", "sntrup1013") {
        ntruprime::SNTRUP1013
    } else if r.is("set", "sntrup1277") {
        ntruprime::SNTRUP1277
    } else if r.is("set", "ntrulpr653") {
        ntruprime::NTRULPR653
    } else if r.is("set", "ntrulpr761") {
        ntruprime::NTRULPR761
    } else if r.is("set", "ntrulpr857") {
        ntruprime::NTRULPR857
    } else if r.is("set", "ntrulpr953") {
        ntruprime::NTRULPR953
    } else if r.is("set", "ntrulpr1013") {
        ntruprime::NTRULPR1013
    } else if r.is("set", "ntrulpr1277") {
        ntruprime::NTRULPR1277
    } else {
        panic!("unknown set")
    }
}

/// A polynomial's random bytes. The reference implementation draws them
/// four at a time.
fn poly_rand(rng: &mut Drbg, p: &Params) -> Vec<u8> {
    rng.pieces(p.poly_rand_len() / 4, 4)
}

fn keygen(rng: &mut Drbg, p: &Params) -> (Vec<u8>, Vec<u8>) {
    if p.is_lpr() {
        let seed = rng.bytes(32);
        let a = poly_rand(rng, p);
        let rho = rng.bytes(32);
        return match ntruprime::ntrulpr_keygen(p, &seed, &a, &rho) {
            Some(k) => k,
            None => panic!("key generation refused its input"),
        };
    }
    // The generator's state after a failed try decides what comes next, so
    // the inverse is tested with a placeholder for the rest of the input.
    let f0 = vec![0u8; p.poly_rand_len()];
    let rho_len = (p.poly_rand_len() / 4 + 3) / 4;
    let rho0 = vec![0u8; rho_len];
    let mut g = poly_rand(rng, p);
    while ntruprime::sntrup_keygen(p, &g, &f0, &rho0).is_none() {
        g = poly_rand(rng, p);
    }
    let f = poly_rand(rng, p);
    let rho = rng.bytes(rho_len);
    match ntruprime::sntrup_keygen(p, &g, &f, &rho) {
        Some(k) => k,
        None => panic!("key generation refused its input"),
    }
}

fn older(t: &mut Tally, i: usize, r: &Record) {
    let pk = r.hex("pk");
    let sk = r.hex("sk");
    let ct = r.hex("ct");
    let ss = r.hex("ss");
    let rand = r.hex("r_rand");
    match sntrup4591761::keygen(&r.hex("g_rand"), &r.hex("f_rand")) {
        Some((pk2, sk2)) => {
            t.check("older pk", i, katfile::equal(&pk, &pk2));
            t.check("older sk", i, katfile::equal(&sk, &sk2));
        }
        None => t.check("older keygen refused", i, false),
    }
    match sntrup4591761::encaps(&pk, &rand) {
        Some((c, k)) => {
            t.check("older ct", i, katfile::equal(&c, &ct));
            t.check("older ss", i, katfile::equal(&k, &ss));
        }
        None => t.check("older encaps refused", i, false),
    }
    match sntrup4591761::decaps(&sk, &ct) {
        Some(k) => t.check("older decaps", i, katfile::equal(&k, &ss)),
        None => t.check("older decaps refused", i, false),
    }
    // Any damage is refused.
    t.check("older short ct", i, sntrup4591761::decaps(&sk, &ct[1..]).is_none());
    t.check("older short pk", i, sntrup4591761::encaps(&pk[1..], &rand).is_none());
    let mut bad = ct;
    let mut at = i % 40;
    while at < bad.len() {
        bad[at] ^= 1 << (i % 8) as u32;
        t.check("older damaged ct", i, sntrup4591761::decaps(&sk, &bad).is_none());
        bad[at] ^= 1 << (i % 8) as u32;
        at += 200;
    }
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        if r.is("set", "sntrup4591761") {
            older(&mut t, i, r);
            i += 1;
            continue;
        }
        let p = params(r);
        let pk = r.hex("pk");
        let sk = r.hex("sk");
        let ct = r.hex("ct");
        let ss = r.hex("ss");
        let mut rng = Drbg::new(&r.hex("seed"));
        let (pk2, sk2) = keygen(&mut rng, &p);
        t.check("keygen pk", i, katfile::equal(&pk, &pk2));
        t.check("keygen sk", i, katfile::equal(&sk, &sk2));
        let rand = if p.is_lpr() { rng.bytes(32) } else { poly_rand(&mut rng, &p) };
        match ntruprime::encaps(&p, &pk, &rand) {
            Some((c, k)) => {
                t.check("encaps ct", i, katfile::equal(&c, &ct));
                t.check("encaps ss", i, katfile::equal(&k, &ss));
            }
            None => t.check("encaps refused", i, false),
        }
        match ntruprime::decaps(&p, &sk, &ct) {
            Some(k) => t.check("decaps ss", i, katfile::equal(&k, &ss)),
            None => t.check("decaps refused", i, false),
        }
        // A damaged ciphertext gives another key, and the same one twice.
        let mut bad = ct;
        let at = (i * 97) % bad.len();
        bad[at] ^= 1 << (i % 8) as u32;
        match (ntruprime::decaps(&p, &sk, &bad), ntruprime::decaps(&p, &sk, &bad)) {
            (Some(a), Some(b)) => {
                t.check("damaged ct", i, !katfile::equal(&a, &ss) && katfile::equal(&a, &b));
            }
            _ => t.check("damaged ct refused", i, false),
        }
        t.check("short ct", i, ntruprime::decaps(&p, &sk, &bad[1..]).is_none());
        i += 1;
    }
    t.finish("ntruprime");
}
