// Known-answer tests for FrodoKEM and eFrodoKEM against the test files of
// the reference implementation. The random bytes of each case come from
// its seed, as in NIST's generator.

use frodo::Params;
use katfile::{Record, Tally};
use nistrng::Drbg;

fn params(r: &Record) -> Params {
    if r.is("set", "frodokem640aes") {
        frodo::FRODO640_AES
    } else if r.is("set", "frodokem640shake") {
        frodo::FRODO640_SHAKE
    } else if r.is("set", "frodokem976aes") {
        frodo::FRODO976_AES
    } else if r.is("set", "frodokem976shake") {
        frodo::FRODO976_SHAKE
    } else if r.is("set", "frodokem1344aes") {
        frodo::FRODO1344_AES
    } else if r.is("set", "frodokem1344shake") {
        frodo::FRODO1344_SHAKE
    } else if r.is("set", "efrodokem640aes") {
        frodo::EFRODO640_AES
    } else if r.is("set", "efrodokem640shake") {
        frodo::EFRODO640_SHAKE
    } else if r.is("set", "efrodokem976aes") {
        frodo::EFRODO976_AES
    } else if r.is("set", "efrodokem976shake") {
        frodo::EFRODO976_SHAKE
    } else if r.is("set", "efrodokem1344aes") {
        frodo::EFRODO1344_AES
    } else if r.is("set", "efrodokem1344shake") {
        frodo::EFRODO1344_SHAKE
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
        let rand = rng.bytes(p.keygen_rand_len());
        match frodo::keygen(&p, &rand) {
            Some((pk2, sk2)) => {
                t.check("keygen pk", i, katfile::equal(&pk, &pk2));
                t.check("keygen sk", i, katfile::equal(&sk, &sk2));
            }
            None => t.check("keygen refused", i, false),
        }
        let mu = rng.bytes(p.encaps_rand_len());
        match frodo::encaps(&p, &pk, &mu) {
            Some((c, k)) => {
                t.check("encaps ct", i, katfile::equal(&c, &ct));
                t.check("encaps ss", i, katfile::equal(&k, &ss));
            }
            None => t.check("encaps refused", i, false),
        }
        match frodo::decaps(&p, &sk, &ct) {
            Some(k) => t.check("decaps ss", i, katfile::equal(&k, &ss)),
            None => t.check("decaps refused", i, false),
        }
        // A damaged ciphertext gives SHAKE(ct || s), where s starts sk. One
        // byte is damaged in the first part and one in the last.
        let places = [(i * 97) % ct.len(), ct.len() - 1];
        let mut k = 0;
        while k < 2 {
            let mut joined = Vec::new();
            let mut j = 0;
            while j < ct.len() {
                joined.push(ct[j]);
                j += 1;
            }
            joined[places[k]] ^= 1 << (i % 8) as u32;
            let mut ok = false;
            if let Some(got) = frodo::decaps(&p, &sk, &joined) {
                j = 0;
                while j < p.key_len() {
                    joined.push(sk[j]);
                    j += 1;
                }
                let mut want = vec![0u8; p.key_len()];
                if p.key_len() == 16 {
                    sha3::shake128(&joined, &mut want);
                } else {
                    sha3::shake256(&joined, &mut want);
                }
                ok = katfile::equal(&got, &want);
            }
            t.check("damaged ct", i, ok);
            k += 1;
        }
        t.check("short ct", i, frodo::decaps(&p, &sk, &ct[1..]).is_none());
        i += 1;
    }
    t.finish("frodo");
}
