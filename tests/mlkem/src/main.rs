// Known-answer tests for ML-KEM against the NIST ACVP vectors.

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

fn main() {
    let records = katfile::load_from_args();
    let mut t = Tally::new();
    let mut i = 0;
    while i < records.len() {
        let r = &records[i];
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
            match mlkem::decaps(&p, &r.hex("dk"), &r.hex("c")) {
                Some(k) => t.check("decaps k", tc, katfile::equal(&k, &r.hex("k"))),
                None => t.check("decaps refused", tc, false),
            }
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
