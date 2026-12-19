// Known-answer tests for X25519 against RFC 7748 and Wycheproof.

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
        let secret = to32(&r.hex("secret"));
        let want = r.hex("shared");
        if r.is("op", "iterate") {
            // RFC 7748, section 5.2: the output becomes the scalar, and the
            // scalar becomes the point.
            let mut k = secret;
            let mut u = secret;
            let mut n = r.num("count");
            while n > 0 {
                let next = x25519::x25519(&k, &u);
                u = k;
                k = next;
                n -= 1;
            }
            t.check("iterate", i, katfile::equal(&k, &want));
        } else if r.is("op", "public") {
            t.check("public key", i, katfile::equal(&x25519::public_key(&secret), &want));
        } else {
            let public = to32(&r.hex("public"));
            t.check("x25519", i, katfile::equal(&x25519::x25519(&secret, &public), &want));
            let mut zero = true;
            let mut k = 0;
            while k < 32 {
                zero = zero && want[k] == 0;
                k += 1;
            }
            match x25519::agree(&secret, &public) {
                Some(x) => t.check("agree", i, !zero && katfile::equal(&x, &want)),
                None => t.check("agree refused", i, zero),
            }
        }
        i += 1;
    }
    t.finish("x25519");
}
