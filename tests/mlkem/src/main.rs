// Known-answer tests for ML-KEM against the vectors of NIST ACVP and
// Wycheproof, and for Kyber of round 3 against its submission's test files.

use katfile::{Record, Tally};
use nistrng::Drbg;

fn to32(v: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = v[i];
        i += 1;
    }
    out
}

/// The record's secret key, which it may give as a seed.
fn secret_key(p: &mlkem::Params, r: &Record) -> Vec<u8> {
    if r.has("d") {
        mlkem::keygen(p, &to32(&r.hex("d")), &to32(&r.hex("z"))).1
    } else {
        r.hex("dk")
    }
}

fn kyber(t: &mut Tally, i: usize, r: &Record) {
    let p = if r.is("set", "Kyber512") {
        mlkem::MLKEM512
    } else if r.is("set", "Kyber768") {
        mlkem::MLKEM768
    } else {
        mlkem::MLKEM1024
    };
    let pk = r.hex("pk");
    let sk = r.hex("sk");
    let ss = r.hex("ss");
    let mut ct = r.hex("ct");
    let mut rng = Drbg::new(&r.hex("seed"));
    let d = to32(&rng.bytes(32));
    let z = to32(&rng.bytes(32));
    let (pk2, sk2) = mlkem::kyber::keygen(&p, &d, &z);
    t.check("kyber pk", i, katfile::equal(&pk, &pk2));
    t.check("kyber sk", i, katfile::equal(&sk, &sk2));
    let m = to32(&rng.bytes(32));
    match mlkem::kyber::encaps(&p, &pk, &m) {
        Some((c, k)) => {
            t.check("kyber ct", i, katfile::equal(&c, &ct));
            t.check("kyber ss", i, katfile::equal(&k, &ss));
        }
        None => t.check("kyber encaps refused", i, false),
    }
    match mlkem::kyber::decaps(&p, &sk, &ct) {
        Some(k) => t.check("kyber decaps", i, katfile::equal(&k, &ss)),
        None => t.check("kyber decaps refused", i, false),
    }
    t.check("kyber short ct", i, mlkem::kyber::decaps(&p, &sk, &ct[1..]).is_none());
    // ML-KEM finds another key in the same ciphertext.
    match mlkem::decaps(&p, &sk, &ct) {
        Some(k) => t.check("kyber is not ML-KEM", i, !katfile::equal(&k, &ss)),
        None => t.check("ML-KEM refused the key", i, false),
    }
    // A damaged ciphertext gives SHAKE256(z || SHA3-256(ct)).
    let at = (i * 97) % ct.len();
    ct[at] ^= 1;
    let mut both = z_of(&sk);
    let h = sha3::sha3_256(&ct);
    let mut k = 0;
    while k < 32 {
        both.push(h[k]);
        k += 1;
    }
    let mut want = [0u8; 32];
    sha3::shake256(&both, &mut want);
    match mlkem::kyber::decaps(&p, &sk, &ct) {
        Some(k) => t.check("kyber damaged ct", i, katfile::equal(&k, &want)),
        None => t.check("kyber damaged ct refused", i, false),
    }
}

/// The last 32 bytes of the secret key, which are z.
fn z_of(sk: &[u8]) -> Vec<u8> {
    let mut z = Vec::new();
    let mut i = sk.len() - 32;
    while i < sk.len() {
        z.push(sk[i]);
        i += 1;
    }
    z
}

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
        if r.has("seed") {
            kyber(&mut t, i, r);
            i += 1;
            continue;
        }
        let tc = r.num("tc");
        let p = if r.is("set", "ML-KEM-512") {
            mlkem::MLKEM512
        } else if r.is("set", "ML-KEM-768") {
            mlkem::MLKEM768
        } else {
            mlkem::MLKEM1024
        };
        if r.is("op", "keygen") {
            let d = to32(&r.hex("d"));
            let z = to32(&r.hex("z"));
            let (ek, dk) = mlkem::keygen(&p, &d, &z);
            t.check("keygen ek", tc, katfile::equal(&ek, &r.hex("ek")));
            t.check("keygen dk", tc, katfile::equal(&dk, &r.hex("dk")));
        } else if r.is("op", "encapsulation") {
            let m = to32(&r.hex("m"));
            match mlkem::encaps(&p, &r.hex("ek"), &m) {
                Some((c, k)) => {
                    t.check("encaps c", tc, katfile::equal(&c, &r.hex("c")));
                    t.check("encaps k", tc, katfile::equal(&k, &r.hex("k")));
                }
                None => t.check("encaps refused", tc, false),
            }
        } else if r.is("op", "decapsulation") {
            match mlkem::decaps(&p, &secret_key(&p, r), &r.hex("c")) {
                Some(k) => t.check("decaps k", tc, katfile::equal(&k, &r.hex("k"))),
                None => t.check("decaps refused", tc, false),
            }
        } else if r.is("op", "encapsulationRefuse") {
            let m = to32(&r.hex("m"));
            t.check("encaps refuse", tc, mlkem::encaps(&p, &r.hex("ek"), &m).is_none());
        } else if r.is("op", "decapsulationRefuse") {
            t.check("decaps refuse", tc, mlkem::decaps(&p, &secret_key(&p, r), &r.hex("c")).is_none());
        } else if r.is("op", "encapsulationKeyCheck") {
            t.check("ek check", tc, mlkem::check_ek(&p, &r.hex("ek")) == (r.num("pass") == 1));
        } else if r.is("op", "decapsulationKeyCheck") {
            t.check("dk check", tc, mlkem::check_dk(&p, &r.hex("dk")) == (r.num("pass") == 1));
        } else {
            t.check("unknown op", tc, false);
        }
        i += 1;
    }
    t.finish("mlkem");
}
